#include "tr_panel_peer_actions.h"
#include "tr_proc.h"

static bool is_valid_http_url(const char *url) {
    if (!url) return false;
    size_t prefix = 0;
    if (strncmp(url, "https://", 8) == 0) {
        prefix = 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        prefix = 7;
    } else {
        return false;
    }
    size_t len = strlen(url);
    if (len <= prefix || len >= 296) return false;
    for (size_t i = prefix; i < len; ++i) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c >= 0x7F) return false;
        switch (c) {
        case '\'': case '"': case '`': case '$': case ';': case '|':
        case '&':  case '<': case '>': case '(': case ')': case '\\':
        case '{':  case '}':
            return false;
        default:
            break;
        }
    }
    return true;
}

static void launch_peer_url(const char *url) {
    if (!is_valid_http_url(url)) return;
    char url_buf[300];
    snprintf(url_buf, sizeof(url_buf), "%s", url);

    if (tr_proc_find_in_path("omarchy-launch-webapp")) {
        const char *argv[] = { "omarchy-launch-webapp", url_buf, NULL };
        (void)tr_proc_spawn_detached(argv, NULL);
        return;
    }

    static const char *const kBrowsers[] = {
        "google-chrome-stable",
        "google-chrome",
        "chromium",
        "brave",
    };
    char app_arg[320];
    snprintf(app_arg, sizeof(app_arg), "--app=%s", url_buf);
    for (size_t i = 0; i < sizeof(kBrowsers) / sizeof(kBrowsers[0]); ++i) {
        if (tr_proc_find_in_path(kBrowsers[i])) {
            const char *argv[] = { kBrowsers[i], app_arg, NULL };
            (void)tr_proc_spawn_detached(argv, NULL);
            return;
        }
    }

    const char *argv[] = { "xdg-open", url_buf, NULL };
    const char *unset_display[] = { "DISPLAY", NULL };
    (void)tr_proc_spawn_detached(argv, getenv("WAYLAND_DISPLAY") != NULL ? unset_display : NULL);
}

typedef struct {
    tr_wl_panel_t *panel;
    bool host_running;
    uint16_t host_port;
    char hostname[128];
    char peer_id[128];
    char peer_dns[256];
    char peer_query[256];
    tr_lan_iface_t wol_lans[TR_WOL_MAX_PEER_LANS];
    size_t wol_lan_count;
    tr_wol_online_peer_t online_peers[TR_TS_MAX_PEERS];
    size_t online_peer_count;
} tr_wake_job_t;

static void *wake_worker_main(void *arg) {
    tr_wake_job_t *job = (tr_wake_job_t *)arg;
    tr_wl_panel_t *p = job->panel;

    char feedback[96] = {0};
    bool is_err = false;

    if (job->host_running && job->host_port != 0 && job->peer_query[0]) {
        tr_jb_t jb;
        tr_jb_init(&jb, 128);
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "peer", job->peer_query);
        tr_jb_obj_end(&jb);
        size_t plen = 0;
        char *payload = tr_jb_take(&jb, &plen);

        char resp_buf[4096];
        const char *rbody = NULL;
        size_t rlen = 0;
        int rstatus = 0;
        bool ok = payload && tr_panel_local_http_request(job->host_port, "POST", "/api/wake",
                                                         payload, TR_WOL_WAKE_DEADLINE_MS + 3000,
                                                         resp_buf, sizeof(resp_buf),
                                                         &rbody, &rlen, &rstatus);
        free(payload);

        tr_jv_t *root = (ok && rbody && rlen > 0) ? tr_json_parse(rbody, rlen) : NULL;
        if (ok && rstatus == 200 && tr_jv_is_obj(root)) {
            bool relayed = tr_jv_bool(tr_jv_get(root, "relayed"), false);
            const char *via = tr_jv_str(tr_jv_get(root, "via"), "");
            if (relayed && via[0]) {
                snprintf(feedback, sizeof(feedback), "Wake sent via %s", via);
            } else {
                snprintf(feedback, sizeof(feedback), "Wake signal sent");
            }
            is_err = false;
        } else {
            const char *e = tr_jv_is_obj(root) ? tr_jv_str(tr_jv_get(root, "error"), NULL) : NULL;
            snprintf(feedback, sizeof(feedback), "%s", (e && e[0]) ? e : "Wake failed");
            is_err = true;
        }
        tr_json_free(root);
    } else {
        tr_wol_wake_result_t wr;
        tr_wol_wake_interfaces(job->wol_lans, job->wol_lan_count, NULL,
                               job->online_peers, job->online_peer_count, job->hostname,
                               NULL, 0, NULL, NULL, NULL, &wr);
        if (wr.ok) {
            if (wr.relayed && wr.via[0]) {
                snprintf(feedback, sizeof(feedback), "Wake sent via %s", wr.via);
            } else {
                snprintf(feedback, sizeof(feedback), "Wake signal sent");
            }
            is_err = false;
        } else {
            snprintf(feedback, sizeof(feedback), "%s", wr.error[0] ? wr.error : "Wake failed");
            is_err = true;
        }
    }

    if (p->wake_mu_init) pthread_mutex_lock(&p->wake_mu);
    snprintf(p->wake_peer_id, sizeof(p->wake_peer_id), "%s", job->peer_id);
    snprintf(p->wake_peer_dns, sizeof(p->wake_peer_dns), "%s", job->peer_dns);
    snprintf(p->wake_feedback, sizeof(p->wake_feedback), "%s", feedback);
    p->wake_is_err = is_err;
    p->wake_done = true;
    if (p->wake_mu_init) pthread_mutex_unlock(&p->wake_mu);

    if (p->wake_evfd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(p->wake_evfd, &one, sizeof(one));
        (void)wr;
    }

    free(job);
    return NULL;
}

void tr_panel_poll_wake_result(tr_wl_panel_t *p, int64_t now) {
    if (!p || !p->wake_thread_active) return;

    bool done = false;
    char pid[128] = {0};
    char pdns[256] = {0};
    char fb[96] = {0};
    bool is_err = false;

    if (p->wake_mu_init) pthread_mutex_lock(&p->wake_mu);
    if (p->wake_done) {
        done = true;
        snprintf(pid, sizeof(pid), "%s", p->wake_peer_id);
        snprintf(pdns, sizeof(pdns), "%s", p->wake_peer_dns);
        snprintf(fb, sizeof(fb), "%s", p->wake_feedback);
        is_err = p->wake_is_err;
        p->wake_done = false;
    }
    if (p->wake_mu_init) pthread_mutex_unlock(&p->wake_mu);

    if (!done) return;

    pthread_join(p->wake_thread, NULL);
    p->wake_thread_active = false;

    bool matched = false;
    for (size_t i = 0; i < p->state.peer_count; ++i) {
        tr_panel_peer_t *peer = &p->state.peers[i];
        if ((pid[0] && peer->id[0] && strcmp(peer->id, pid) == 0) ||
            (pdns[0] && peer->dns[0] && strcmp(peer->dns, pdns) == 0)) {
            peer->waking_until_ms = 0;
            snprintf(peer->wake_feedback, sizeof(peer->wake_feedback), "%s",
                     fb[0] ? fb : "Wake signal sent");
            peer->wake_feedback_is_err = is_err;
            peer->wake_feedback_until_ms = now + 4000;
            matched = true;
            break;
        }
    }
    if (!matched && fb[0]) {
        tr_panel_show_toast(p, fb, 2400);
    }
    p->dirty = true;
}

void tr_panel_cleanup_wake(tr_wl_panel_t *p) {
    if (!p) return;
    if (p->wake_thread_active) {
        pthread_join(p->wake_thread, NULL);
        p->wake_thread_active = false;
        p->wake_done = false;
    }
    if (p->wake_mu_init) {
        pthread_mutex_destroy(&p->wake_mu);
        p->wake_mu_init = false;
    }
    if (p->wake_evfd >= 0) {
        close(p->wake_evfd);
        p->wake_evfd = -1;
    }
}

void tr_panel_action_peer_click(tr_wl_panel_t *p, int idx) {
    if (idx < 0 || (size_t)idx >= p->state.peer_count) return;
    tr_panel_peer_t *peer = &p->state.peers[idx];
    int64_t now = tr_panel_monotonic_ms();
    if (peer->online && peer->url[0]) {
        if (now < peer->connecting_until_ms) return;
        peer->connecting_until_ms = now + 2200;
        launch_peer_url(peer->url);
        p->dirty = true;
    } else if (!peer->online && peer->can_wake) {
        if (now < peer->waking_until_ms || p->wake_thread_active) return;
        peer->wake_feedback[0] = '\0';
        peer->wake_feedback_until_ms = 0;
        if (p->cfg.fuzz_steps > 0) {
            snprintf(peer->pending_wake_feedback, sizeof(peer->pending_wake_feedback), "Wake signal sent");
            peer->pending_wake_is_err = false;
            peer->waking_until_ms = now + 1100;
            p->dirty = true;
            return;
        }
        tr_wake_job_t *job = (tr_wake_job_t *)calloc(1, sizeof(*job));
        if (!job) {
            tr_panel_show_toast(p, "Out of memory", 2000);
            return;
        }
        job->panel = p;
        job->host_running = p->state.host_running;
        job->host_port = p->state.host_port;
        snprintf(job->hostname, sizeof(job->hostname), "%s", p->state.hostname);
        snprintf(job->peer_id, sizeof(job->peer_id), "%s", peer->id);
        snprintf(job->peer_dns, sizeof(job->peer_dns), "%s", peer->dns);
        const char *q = peer->id[0] ? peer->id : (peer->dns[0] ? peer->dns : peer->hostname);
        snprintf(job->peer_query, sizeof(job->peer_query), "%s", q);
        job->wol_lan_count = peer->wol_lan_count <= TR_WOL_MAX_PEER_LANS
                                 ? peer->wol_lan_count
                                 : TR_WOL_MAX_PEER_LANS;
        if (job->wol_lan_count > 0) {
            memcpy(job->wol_lans, peer->wol_lans, job->wol_lan_count * sizeof(peer->wol_lans[0]));
        }
        for (size_t oi = 0; oi < p->state.peer_count && job->online_peer_count < TR_TS_MAX_PEERS; ++oi) {
            const tr_panel_peer_t *op = &p->state.peers[oi];
            if (!op->online || !op->dns[0] || op->wol_lan_count == 0) continue;
            tr_wol_online_peer_t *dst = &job->online_peers[job->online_peer_count++];
            memset(dst, 0, sizeof(*dst));
            snprintf(dst->id, sizeof(dst->id), "%s", op->id);
            snprintf(dst->name, sizeof(dst->name), "%s", op->hostname);
            snprintf(dst->dns, sizeof(dst->dns), "%s", op->dns);
            dst->lan_count = op->wol_lan_count;
            memcpy(dst->lans, op->wol_lans, op->wol_lan_count * sizeof(op->wol_lans[0]));
            dst->available = true;
        }
        p->wake_done = false;
        if (pthread_create(&p->wake_thread, NULL, wake_worker_main, job) == 0) {
            p->wake_thread_active = true;
            peer->pending_wake_feedback[0] = '\0';
            peer->waking_until_ms = now + 20000;
            p->dirty = true;
        } else {
            free(job);
            tr_panel_show_toast(p, "Failed to start Wake-on-LAN worker", 2000);
        }
    }
}


/* ------------------------------------------------------------------ *
 * Tailscale install / service / sign-in worker                       *
 *                                                                    *
 * Runs the privileged operation on a worker thread so the panel      *
 * never blocks, then re-probes the real state: success is reported    *
 * only after the CLI and the service have been verified.             *
 * ------------------------------------------------------------------ */

typedef struct {
    tr_wl_panel_t *panel;
    tr_ts_action_t action;
} tr_ts_job_t;

static void *ts_worker_main(void *arg) {
    tr_ts_job_t *job = (tr_ts_job_t *)arg;
    tr_wl_panel_t *p = job->panel;
    tr_ts_action_t action = job->action;
    free(job);

    char feedback[160] = {0};
    bool is_err = false;
    tr_tsi_status_t result;
    memset(&result, 0, sizeof(result));

    switch (action) {
    case TR_TS_ACTION_INSTALL:
    case TR_TS_ACTION_RECHECK: {
        char distro[32] = {0};
        char arch[16] = {0};
        tr_ts_detect_platform(distro, sizeof(distro), arch, sizeof(arch));
        int rc = tr_ts_install_with(distro, arch, &result);
        if (rc == 0) {
            snprintf(feedback, sizeof(feedback), "Tailscale %s installed and running",
                     result.version[0] ? result.version : "");
        } else {
            snprintf(feedback, sizeof(feedback), "%s",
                     result.error[0] ? result.error : "Tailscale install failed");
            is_err = true;
        }
        break;
    }
    case TR_TS_ACTION_START_SERVICE: {
        char distro[32] = {0};
        char arch[16] = {0};
        tr_ts_detect_platform(distro, sizeof(distro), arch, sizeof(arch));
        int rc = tr_ts_start_service_with(distro, arch, &result);
        if (rc == 0) {
            snprintf(feedback, sizeof(feedback), "Tailscale service started");
        } else {
            snprintf(feedback, sizeof(feedback), "%s",
                     result.error[0] ? result.error : "Could not start tailscaled");
            is_err = true;
        }
        break;
    }
    case TR_TS_ACTION_LOGIN: {
        char url[300] = {0};
        char err[128] = {0};
        if (tr_ts_login_url(url, sizeof(url), err, sizeof(err)) == 0) {
            launch_peer_url(url);
            snprintf(feedback, sizeof(feedback), "Finish Tailscale sign-in in your browser");
        } else {
            snprintf(feedback, sizeof(feedback), "%s", err[0] ? err : "Could not start Tailscale sign-in");
            is_err = true;
        }
        (void)tr_ts_probe(&result);
        break;
    }
    default:
        break;
    }

    if (p->ts_mu_init) pthread_mutex_lock(&p->ts_mu);
    p->ts_result = result;
    snprintf(p->ts_feedback, sizeof(p->ts_feedback), "%s", feedback);
    p->ts_feedback_is_err = is_err;
    p->ts_done = true;
    if (p->ts_mu_init) pthread_mutex_unlock(&p->ts_mu);
    return NULL;
}

void tr_panel_action_ts(tr_wl_panel_t *p) {
    if (!p || p->state.ts_busy || p->ts_thread_active) return; /* one at a time */
    tr_ts_action_t action = p->state.ts.action;
    if (action == TR_TS_ACTION_NONE) return;

    if (p->cfg.fuzz_steps > 0) {
        tr_panel_show_toast(p, "Install Tailscale", 1200);
        return;
    }

    tr_ts_job_t *job = (tr_ts_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        tr_panel_show_toast(p, "Out of memory", 2000);
        return;
    }
    job->panel = p;
    job->action = action;
    p->state.ts_busy = true;
    p->ts_done = false;
    p->ts_feedback_is_err = false;
    if (pthread_create(&p->ts_thread, NULL, ts_worker_main, job) == 0) {
        p->ts_thread_active = true;
        p->dirty = true;
    } else {
        p->state.ts_busy = false;
        free(job);
        tr_panel_show_toast(p, "Could not start Tailscale worker", 2000);
    }
}

void tr_panel_poll_ts_result(tr_wl_panel_t *p, int64_t now) {
    if (!p || !p->ts_thread_active) return;
    (void)now;

    bool done = false;
    tr_tsi_status_t result;
    char feedback[160] = {0};
    bool is_err = false;

    if (p->ts_mu_init) pthread_mutex_lock(&p->ts_mu);
    if (p->ts_done) {
        done = true;
        result = p->ts_result;
        snprintf(feedback, sizeof(feedback), "%s", p->ts_feedback);
        is_err = p->ts_feedback_is_err;
        p->ts_done = false;
    }
    if (p->ts_mu_init) pthread_mutex_unlock(&p->ts_mu);

    if (!done) return;

    pthread_join(p->ts_thread, NULL);
    p->ts_thread_active = false;
    p->state.ts_busy = false;
    p->state.ts = result;
    p->state.ts_probed = true;
    if (feedback[0]) {
        tr_panel_show_toast(p, feedback, is_err ? 4200 : 2600);
    }
    p->dirty = true;
}

void tr_panel_cleanup_ts(tr_wl_panel_t *p) {
    if (!p) return;
    if (p->ts_thread_active) {
        pthread_join(p->ts_thread, NULL);
        p->ts_thread_active = false;
        p->ts_done = false;
    }
    if (p->ts_mu_init) {
        pthread_mutex_destroy(&p->ts_mu);
        p->ts_mu_init = false;
    }
}
