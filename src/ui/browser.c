#include "browser.h"

static void clear_console_logs(TbBrowser *b) {
    for (int i = 0; i < b->console_count; i++) {
        tb_free(b->console_logs[i].text);
        b->console_logs[i].text = NULL;
    }
    b->console_count = 0;
}

void tb_browser_log(TbBrowser *b, JsLogLevel level, const char *msg) {
    if (!b) return;
    if (level == JS_LOG_CLEAR) {
        clear_console_logs(b);
        return;
    }
    if (b->console_count >= TB_CONSOLE_MAX) {
        tb_free(b->console_logs[0].text);
        memmove(&b->console_logs[0], &b->console_logs[1],
                (TB_CONSOLE_MAX - 1) * sizeof(TbConsoleEntry));
        b->console_count = TB_CONSOLE_MAX - 1;
    }
    b->console_logs[b->console_count].level = level;
    b->console_logs[b->console_count].text  = tb_strdup(msg ? msg : "");
    b->console_count++;
}

static void cb_console(void *ud, JsLogLevel level, const char *msg) {
    tb_browser_log((TbBrowser *)ud, level, msg);
}

static void cb_alert(void *ud, const char *msg) {
    TbBrowser *b = (TbBrowser *)ud;
    snprintf(b->status_msg, sizeof(b->status_msg), "ALERT: %s", msg ? msg : "");
}

static void cb_node_destroy(void *ud, DomNode *node) {
    TbBrowser *b = (TbBrowser *)ud;
    if (!b || !node) return;
    if (b->editing_node == node) {
        b->editing_node = NULL;
        b->edit_cursor  = 0;
        if (b->vm) b->vm->active_edit_node = NULL;
    }
    if (b->active_node == node) {
        b->active_node = NULL;
    }
    for (int i = 0; i < b->layout.hit_count; i++) {
        if (b->layout.hits[i].node == node) {
            b->layout.hits[i].node = NULL;
        }
    }
}

static void cb_navigate(void *ud, const char *url, bool reload) {
    TbBrowser *b = (TbBrowser *)ud;
    if (!b) return;
    b->pending_nav    = true;
    b->pending_reload = reload;
    if (reload || !url || !*url) {
        snprintf(b->pending_url, sizeof(b->pending_url), "%s", b->current_url);
    } else {
        TbUrl base;
        if (tb_url_parse(b->current_url, &base)) {
            tb_url_resolve(&base, url, b->pending_url, sizeof(b->pending_url));
        } else {
            tb_url_normalize_input(url, b->pending_url, sizeof(b->pending_url));
        }
    }
}

static bool cb_fetch(void *ud, const char *url, const char *method,
                     const char *body, int *out_status, char **out_text) {
    TbBrowser *b = (TbBrowser *)ud;
    char resolved[1536];
    const char *base_str = (b->vm && b->vm->current_url) ? b->vm->current_url : b->current_url;
    TbUrl base;
    memset(&base, 0, sizeof(base));
    bool has_base = tb_url_parse(base_str, &base);
    if (has_base) {
        tb_url_resolve(&base, url, resolved, sizeof(resolved));
    } else {
        tb_url_normalize_input(url, resolved, sizeof(resolved));
    }

    const char *ct    = (b->vm && b->vm->fetch_content_type) ? b->vm->fetch_content_type : "application/json";
    const char *extra = (b->vm && b->vm->fetch_extra_headers) ? b->vm->fetch_extra_headers : NULL;

    TbBuf hdr_buf;
    tb_buf_init(&hdr_buf);
    if (extra && *extra) {
        tb_buf_append_cstr(&hdr_buf, extra);
        if (hdr_buf.len > 0 && hdr_buf.data[hdr_buf.len - 1] != '\n') {
            tb_buf_append_cstr(&hdr_buf, "\r\n");
        }
    }
    TbUrl dest;
    if (has_base && (!extra || !strstr(extra, "Referer:")) &&
        (strcmp(base.scheme, "http") == 0 || strcmp(base.scheme, "https") == 0) &&
        tb_url_parse(resolved, &dest) &&
        !(strcmp(base.scheme, "https") == 0 && strcmp(dest.scheme, "http") == 0)) {
        bool same_origin = (strcmp(base.scheme, dest.scheme) == 0 &&
                            tb_strcasecmp(base.host, dest.host) == 0 &&
                            base.port == dest.port);
        if (same_origin) {
            char ref_url[1536];
            tb_url_format(&base, ref_url, sizeof(ref_url), false);
            tb_buf_printf(&hdr_buf, "Referer: %s\r\n", ref_url);
        } else {
            bool std_port = (strcmp(base.scheme, "http") == 0 && base.port == 80) ||
                            (strcmp(base.scheme, "https") == 0 && base.port == 443);
            if (std_port) tb_buf_printf(&hdr_buf, "Referer: %s://%s/\r\n", base.scheme, base.host);
            else          tb_buf_printf(&hdr_buf, "Referer: %s://%s:%d/\r\n", base.scheme, base.host, base.port);
        }
    }

    TbResponse resp;
    if (!tb_fetch_ex(resolved, method, body, ct, hdr_buf.data, b->insecure_tls, &resp)) {
        tb_buf_free(&hdr_buf);
        *out_status = 0;
        *out_text   = tb_strdup(resp.error);
        tb_response_free(&resp);
        return false;
    }
    tb_buf_free(&hdr_buf);
    *out_status = resp.status;
    *out_text   = resp.body;
    resp.body   = NULL; /* Transfer ownership */
    tb_response_free(&resp);
    return true;
}

void tb_browser_init(TbBrowser *b, int vw, int vh, bool insecure_tls) {
    memset(b, 0, sizeof(*b));
    b->viewport_w   = vw > 20 ? vw : 80;
    b->viewport_h   = vh > 6 ? vh : 24;
    b->insecure_tls = insecure_tls;
    b->focused_hit  = -1;
    b->hist_index   = -1;
    layout_init(&b->layout);
}

static void teardown_current_page(TbBrowser *b) {
    b->editing_node = NULL;
    b->active_node  = NULL;
    b->edit_cursor  = 0;
    b->focused_hit  = -1;
    if (b->vm) {
        js_vm_free(b->vm);
        b->vm = NULL;
    }
    if (b->doc) {
        dom_doc_free(b->doc);
        b->doc = NULL;
    }
    layout_free(&b->layout);
    layout_init(&b->layout);
    tb_mem_trim();
}

void tb_browser_free(TbBrowser *b) {
    if (!b) return;
    teardown_current_page(b);
    layout_free(&b->layout);
    clear_console_logs(b);
    tb_net_cleanup();
    tb_mem_trim();
}

static void collect_links_rec(DomNode *n, DomNodeList *out) {
    if (!n) return;
    if (n->type == DOM_NODE_ELEMENT && n->tag == TAG_LINK) {
        dom_nodelist_push(out, n);
        return;
    }
    for (DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        collect_links_rec(ch, out);
    }
}

static void load_external_stylesheets(TbBrowser *b) {
    if (!b || !b->doc || !b->doc->root) return;
    DomNodeList links;
    dom_nodelist_init(&links);
    collect_links_rec(b->doc->root, &links);

    int ext_loaded = 0;
    TbUrl base_url;
    bool has_base = tb_url_parse(b->current_url, &base_url);

    for (size_t i = 0; i < links.count && ext_loaded < 16; i++) {
        DomNode *ln = links.items[i];
        const char *rel  = dom_get_attr(ln, "rel");
        const char *href = dom_get_attr(ln, "href");
        if (!rel || !href || !*href) continue;
        /* Match rel="stylesheet" (case-insensitive token) */
        bool is_ss = false;
        const char *p = rel;
        while (*p) {
            while (*p && tb_isspace(*p)) p++;
            const char *s = p;
            while (*p && !tb_isspace(*p)) p++;
            if ((size_t)(p - s) == 10 && tb_strncasecmp(s, "stylesheet", 10) == 0) {
                is_ss = true;
                break;
            }
        }
        if (!is_ss) continue;

        char css_url[1536];
        if (has_base) tb_url_resolve(&base_url, href, css_url, sizeof(css_url));
        else tb_url_normalize_input(href, css_url, sizeof(css_url));

        TbResponse cresp;
        if (tb_fetch(css_url, "GET", NULL, NULL, b->insecure_tls, &cresp) &&
            cresp.status >= 200 && cresp.status < 400 && cresp.body) {
            ext_loaded++;
            /* Convert in-DOM <link> into <style> node in-place to preserve cascade order */
            ln->tag = TAG_STYLE;
            tb_free(ln->tag_name);
            ln->tag_name = NULL;
            dom_set_text_content(ln, cresp.body);
            b->doc->dirty_style = true;
        }
        tb_response_free(&cresp);
    }
    dom_nodelist_free(&links);
}

static void collect_scripts_rec(DomNode *n, DomNodeList *out) {
    if (!n) return;
    if (n->type == DOM_NODE_ELEMENT && n->tag == TAG_SCRIPT) {
        dom_nodelist_push(out, n);
        return;
    }
    for (DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        collect_scripts_rec(ch, out);
    }
}

static void execute_page_scripts(TbBrowser *b) {
    if (!b->doc || !b->vm) return;
    DomNodeList scripts;
    dom_nodelist_init(&scripts);
    collect_scripts_rec(b->doc->root, &scripts);

    int ext_loaded = 0;
    TbUrl base_url;
    bool has_base = tb_url_parse(b->current_url, &base_url);

    for (size_t i = 0; i < scripts.count; i++) {
        DomNode *sn = scripts.items[i];
        sn->script_executed = true;
        const char *type = dom_get_attr(sn, "type");
        if (type && *type &&
            tb_strcasecmp(type, "text/javascript") != 0 &&
            tb_strcasecmp(type, "application/javascript") != 0 &&
            tb_strcasecmp(type, "module") != 0) {
            continue; /* Skip application/ld+json etc. */
        }

        const char *src = dom_get_attr(sn, "src");
        if (src && *src) {
            if (ext_loaded >= 16) continue;
            char s_url[1536];
            if (has_base) tb_url_resolve(&base_url, src, s_url, sizeof(s_url));
            else tb_url_normalize_input(src, s_url, sizeof(s_url));

            TbResponse sresp;
            if (tb_fetch(s_url, "GET", NULL, NULL, b->insecure_tls, &sresp) &&
                sresp.status >= 200 && sresp.status < 400 && sresp.body) {
                ext_loaded++;
                js_eval(b->vm, sresp.body, sresp.body_len, NULL);
            } else {
                tb_browser_log(b, JS_LOG_WARN, "Failed loading external script");
            }
            tb_response_free(&sresp);
        } else {
            char *code = dom_get_text_content(sn);
            if (code && *code) {
                js_eval(b->vm, code, strlen(code), NULL);
            }
            tb_free(code);
        }
    }
    dom_nodelist_free(&scripts);

    /* Fire DOMContentLoaded & load events + run 0ms timers */
    js_dispatch_dom_event(b->vm, b->doc->root, "DOMContentLoaded", NULL, false);
    if (b->doc->body) {
        js_dispatch_dom_event(b->vm, b->doc->body, "load", NULL, false);
    }
    if (b->doc->root && b->doc->root != b->doc->body) {
        js_dispatch_dom_event(b->vm, b->doc->root, "load", NULL, false);
    }
    if (b->vm->global_obj) {
        JsVal onload_fn = js_get_prop(b->vm, js_obj_val(b->vm->global_obj), "onload");
        if (onload_fn.type == JS_OBJECT && onload_fn.u.obj &&
            (onload_fn.u.obj->obj_type == OBJ_FUNC || onload_fn.u.obj->obj_type == OBJ_NATIVE_FN)) {
            b->vm->steps = 0;
            js_call(b->vm, onload_fn, js_obj_val(b->vm->global_obj), 0, NULL);
            b->vm->has_thrown = false;
            b->vm->thrown_val = js_undefined();
        }
    }
    js_run_timers(b->vm);
}

static void sync_page_title(TbBrowser *b) {
    if (!b->doc) {
        snprintf(b->page_title, sizeof(b->page_title), "TB");
        return;
    }
    char *t = dom_get_title(b->doc);
    if (t && *t) snprintf(b->page_title, sizeof(b->page_title), "%.255s", t);
    else snprintf(b->page_title, sizeof(b->page_title), "%.255s", b->current_url);
    tb_free(t);
}

static bool navigate_with_method(TbBrowser *b, const char *raw_url, const char *method,
                                 const char *post_body, bool push_history, bool force_reload);

static int hex_val_char(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void percent_decode_str(const char *src, char *out, size_t cap) {
    if (!out || cap == 0) return;
    size_t w = 0;
    for (size_t r = 0; src && src[r] && w + 1 < cap; r++) {
        if (src[r] == '%' && src[r + 1] && src[r + 2]) {
            int hi = hex_val_char(src[r + 1]);
            int lo = hex_val_char(src[r + 2]);
            if (hi >= 0 && lo >= 0) {
                out[w++] = (char)((hi << 4) | lo);
                r += 2;
                continue;
            }
        }
        out[w++] = src[r];
    }
    out[w] = '\0';
}

static DomNode *find_anchor_by_name_rec(DomNode *n, const char *name) {
    if (!n || !name || !*name) return NULL;
    if (n->type == DOM_NODE_ELEMENT && n->tag == TAG_A) {
        const char *nm = dom_get_attr(n, "name");
        if (nm && strcmp(nm, name) == 0) return n;
    }
    for (DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        DomNode *hit = find_anchor_by_name_rec(ch, name);
        if (hit) return hit;
    }
    return NULL;
}

static DomNode *find_fragment_anchor(DomNode *root, const char *frag) {
    if (!root || !frag || !*frag) return NULL;
    DomNode *anc = dom_get_element_by_id(root, frag);
    if (anc) return anc;
    char decoded[256];
    percent_decode_str(frag, decoded, sizeof(decoded));
    if (decoded[0] && strcmp(decoded, frag) != 0) {
        anc = dom_get_element_by_id(root, decoded);
        if (anc) return anc;
    }
    anc = find_anchor_by_name_rec(root, frag);
    if (anc) return anc;
    if (decoded[0] && strcmp(decoded, frag) != 0) {
        anc = find_anchor_by_name_rec(root, decoded);
    }
    return anc;
}

static bool scroll_to_fragment(TbBrowser *b, const char *frag) {
    if (!b || !b->doc || !frag) return false;
    if (frag[0] == '\0' || tb_strcasecmp(frag, "top") == 0) {
        b->scroll_y = 0;
        if (b->vm) b->vm->scroll_y = 0;
        return true;
    }
    DomNode *anc = find_fragment_anchor(b->doc->root, frag);
    if (!anc) return false;
    int hit = layout_find_node_hit(&b->layout, anc);
    if (hit >= 0) {
        b->scroll_y    = b->layout.hits[hit].line_y;
        b->focused_hit = hit;
    } else {
        const DomNode *cur = anc;
        while (cur && cur->box_h == 0 && cur->box_y == 0) cur = cur->parent;
        b->scroll_y = cur ? cur->box_y : anc->box_y;
    }
    if (b->scroll_y < 0) b->scroll_y = 0;
    if (b->vm) b->vm->scroll_y = b->scroll_y;
    return true;
}

static bool is_same_document_url(const char *cur_url, const char *target_url,
                                 bool *out_has_frag, char *out_frag, size_t frag_cap) {
    if (!cur_url || !*cur_url || !target_url || !*target_url) return false;
    TbUrl cu, tu;
    if (!tb_url_parse(cur_url, &cu) || !tb_url_parse(target_url, &tu)) return false;
    if (strcmp(cu.scheme, tu.scheme) != 0) return false;
    if (tb_strcasecmp(cu.host, tu.host) != 0) return false;
    if (cu.port != tu.port) return false;
    if (strcmp(cu.path, tu.path) != 0) return false;
    if (out_has_frag) *out_has_frag = (strchr(target_url, '#') != NULL);
    if (out_frag && frag_cap > 0) snprintf(out_frag, frag_cap, "%s", tu.fragment);
    return true;
}

static void push_history_entry(TbBrowser *b, const char *url, int scroll_y) {
    char url_copy[1536];
    snprintf(url_copy, sizeof(url_copy), "%s", url ? url : "");
    if (b->hist_index + 1 < TB_HISTORY_MAX) {
        b->hist_index++;
    } else {
        memmove(&b->history[0], &b->history[1],
                (TB_HISTORY_MAX - 1) * sizeof(TbHistItem));
        b->hist_index = TB_HISTORY_MAX - 1;
    }
    snprintf(b->history[b->hist_index].url, sizeof(b->history[0].url), "%s", url_copy);
    b->history[b->hist_index].scroll_y = scroll_y;
    b->hist_count = b->hist_index + 1;
}

static void process_pending_nav(TbBrowser *b) {
    int guard = 0;
    while (b->pending_nav && guard++ < 4) {
        b->pending_nav = false;
        bool rel = b->pending_reload;
        b->pending_reload = false;
        char target[1536];
        snprintf(target, sizeof(target), "%s", b->pending_url);
        navigate_with_method(b, target, "GET", NULL, !rel, rel);
    }
}

void tb_browser_relayout_if_needed(TbBrowser *b, bool force) {
    if (!b || !b->doc) return;
    DomNode *focused_node = (b->vm && b->vm->focused_node)
                                ? b->vm->focused_node
                                : ((b->focused_hit >= 0 && b->focused_hit < b->layout.hit_count)
                                       ? b->layout.hits[b->focused_hit].node
                                       : NULL);
    if (force || b->doc->dirty_style || b->doc->dirty_layout ||
        b->layout.viewport_w != b->viewport_w) {
        if (b->vm) {
            b->vm->viewport_w = b->viewport_w;
            b->vm->viewport_h = b->viewport_h;
        }
        layout_build(&b->layout, b->doc, b->viewport_w, b->editing_node, b->edit_cursor);
        sync_page_title(b);
        if (focused_node) {
            b->focused_hit = layout_find_node_hit(&b->layout, focused_node);
        } else if (b->focused_hit >= b->layout.hit_count) {
            b->focused_hit = b->layout.hit_count - 1;
        }
    } else if (b->vm && b->vm->focused_node) {
        int hit = layout_find_node_hit(&b->layout, b->vm->focused_node);
        if (hit >= 0) b->focused_hit = hit;
    }
    if (b->vm) b->vm->focused_node = NULL;
}

static bool navigate_with_method(TbBrowser *b, const char *raw_url, const char *method,
                                 const char *post_body, bool push_history, bool force_reload) {
    char norm[1536];
    tb_url_normalize_input(raw_url, norm, sizeof(norm));

    /* Save current scroll position in history before leaving */
    if (b->hist_index >= 0 && b->hist_index < b->hist_count) {
        b->history[b->hist_index].scroll_y = b->scroll_y;
    }

    /* Fast same-document #fragment navigation (zero HTTP re-fetch, preserves DOM + JS state) */
    bool target_has_frag = false;
    char target_frag[256] = "";
    if (!force_reload && b->doc && post_body == NULL &&
        method && tb_strcasecmp(method, "GET") == 0 &&
        is_same_document_url(b->current_url, norm, &target_has_frag, target_frag, sizeof(target_frag)) &&
        (target_has_frag || strchr(b->current_url, '#') != NULL)) {
        bool hash_changed = (strcmp(b->current_url, norm) != 0);
        snprintf(b->current_url, sizeof(b->current_url), "%s", norm);
        if (b->vm) {
            b->vm->current_url   = b->current_url;
            b->vm->pushed_url[0] = '\0';
        }
        if (target_has_frag) {
            scroll_to_fragment(b, target_frag);
        } else {
            b->scroll_y = 0;
            if (b->vm) b->vm->scroll_y = 0;
        }
        if (push_history) {
            push_history_entry(b, b->current_url, b->scroll_y);
        }
        if (hash_changed && b->vm && b->doc && b->doc->root) {
            js_dispatch_dom_event(b->vm, b->doc->root, "hashchange", NULL, false);
        }
        tb_browser_relayout_if_needed(b, false);
        return true;
    }

    /* Free previous page BEFORE fetching new page so peak memory never doubles */
    teardown_current_page(b);

    TbResponse resp;
    bool ok = tb_fetch(norm, method, post_body, "application/x-www-form-urlencoded",
                       b->insecure_tls, &resp);
    if (!ok) {
        snprintf(b->current_url, sizeof(b->current_url), "%s", norm);
        snprintf(b->status_msg, sizeof(b->status_msg), "Error: %.240s", resp.error);
        TbBuf err_html;
        tb_buf_init(&err_html);
        tb_buf_printf(&err_html,
                      "<html><head><title>Navigation Error</title></head><body>"
                      "<div style='border:1px solid #f87171; padding:1 2; margin:1 2;'>"
                      "<h1 style='color:#f87171'>Navigation Failed</h1>"
                      "<p><strong>URL:</strong> %s</p>"
                      "<p><strong>Reason:</strong> %s</p>"
                      "<p><a href='about:home'>Return to about:home</a></p>"
                      "</div></body></html>",
                      norm, resp.error);
        b->doc = dom_parse_html(err_html.data, err_html.len);
        tb_buf_free(&err_html);
        b->http_status = 0;
    } else {
        snprintf(b->current_url, sizeof(b->current_url), "%s", resp.final_url);
        b->http_status = resp.status;
        snprintf(b->status_msg, sizeof(b->status_msg), "HTTP %d (%zu bytes)",
                 resp.status, resp.body_len);

        if (strstr(resp.content_type, "text/plain") || strstr(resp.content_type, "application/json")) {
            TbBuf pre;
            tb_buf_init(&pre);
            tb_buf_append_cstr(&pre, "<html><body><pre>");
            for (size_t i = 0; i < resp.body_len; i++) {
                char c = resp.body[i];
                if (c == '<') tb_buf_append_cstr(&pre, "&lt;");
                else if (c == '>') tb_buf_append_cstr(&pre, "&gt;");
                else if (c == '&') tb_buf_append_cstr(&pre, "&amp;");
                else tb_buf_append_char(&pre, c);
            }
            tb_buf_append_cstr(&pre, "</pre></body></html>");
            b->doc = dom_parse_html(pre.data, pre.len);
            tb_buf_free(&pre);
        } else {
            b->doc = dom_parse_html(resp.body, resp.body_len);
        }
    }
    /* Free raw HTML buffer immediately now that DOM is constructed */
    tb_response_free(&resp);

    load_external_stylesheets(b);
    if (b->doc) {
        css_compute_document_ex(b->doc, NULL, b->viewport_w);
    }

    b->scroll_y = 0;
    b->vm       = js_vm_new();
    if (b->vm && b->doc) {
        b->vm->viewport_w    = b->viewport_w;
        b->vm->viewport_h    = b->viewport_h;
        b->vm->scroll_y_ptr  = &b->scroll_y;
        b->vm->on_console      = cb_console;
        b->vm->on_alert        = cb_alert;
        b->vm->on_navigate     = cb_navigate;
        b->vm->on_fetch        = cb_fetch;
        b->vm->on_node_destroy = cb_node_destroy;
        b->vm->host_userdata   = b;

        js_bind_document(b->vm, b->doc, b->current_url);
        execute_page_scripts(b);
        if (b->vm->pushed_url[0]) {
            snprintf(b->current_url, sizeof(b->current_url), "%s", b->vm->pushed_url);
            b->vm->current_url = b->current_url;
        }
        js_gc_collect(b->vm);
    }

    if (push_history) {
        push_history_entry(b, b->current_url, 0);
    }

    tb_browser_relayout_if_needed(b, true);

    /* Scroll to #fragment target if URL has one */
    TbUrl pu;
    if (b->doc && tb_url_parse(b->current_url, &pu) && pu.fragment[0]) {
        scroll_to_fragment(b, pu.fragment);
        if (push_history && b->hist_index >= 0 && b->hist_index < b->hist_count) {
            b->history[b->hist_index].scroll_y = b->scroll_y;
        }
    }

    tb_mem_trim();
    process_pending_nav(b);
    return ok;
}

bool tb_browser_navigate(TbBrowser *b, const char *url_or_input, bool push_history) {
    if (!b || !url_or_input) return false;
    if (tb_strncasecmp(url_or_input, "javascript:", 11) == 0) {
        return tb_browser_eval_repl(b, url_or_input + 11);
    }
    return navigate_with_method(b, url_or_input, "GET", NULL, push_history, false);
}

bool tb_browser_back(TbBrowser *b) {
    if (!b || b->hist_index <= 0) return false;
    b->history[b->hist_index].scroll_y = b->scroll_y;
    b->hist_index--;
    int saved_scroll = b->history[b->hist_index].scroll_y;
    bool ok = tb_browser_navigate(b, b->history[b->hist_index].url, false);
    b->scroll_y = saved_scroll;
    if (b->vm) b->vm->scroll_y = saved_scroll;
    return ok;
}

bool tb_browser_forward(TbBrowser *b) {
    if (!b || b->hist_index + 1 >= b->hist_count) return false;
    b->history[b->hist_index].scroll_y = b->scroll_y;
    b->hist_index++;
    int saved_scroll = b->history[b->hist_index].scroll_y;
    bool ok = tb_browser_navigate(b, b->history[b->hist_index].url, false);
    b->scroll_y = saved_scroll;
    if (b->vm) b->vm->scroll_y = saved_scroll;
    return ok;
}

bool tb_browser_reload(TbBrowser *b) {
    if (!b || !b->current_url[0]) return false;
    int saved_scroll = b->scroll_y;
    char url[1536];
    snprintf(url, sizeof(url), "%s", b->current_url);
    bool ok = navigate_with_method(b, url, "GET", NULL, false, true);
    b->scroll_y = saved_scroll;
    if (b->vm) b->vm->scroll_y = saved_scroll;
    return ok;
}

int tb_browser_tick(TbBrowser *b) {
    if (!b || !b->vm) return -1;
    int wait_ms = js_run_timers(b->vm);
    process_pending_nav(b);
    tb_browser_relayout_if_needed(b, false);
    return wait_ms;
}

static void url_encode_append(TbBuf *out, const char *s) {
    for (; s && *s; s++) {
        uint8_t c = (uint8_t)*s;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            tb_buf_append_char(out, (char)c);
        } else if (c == ' ') {
            tb_buf_append_char(out, '+');
        } else {
            tb_buf_printf(out, "%%%02X", c);
        }
    }
}

static void collect_form_fields(DomNode *n, DomNode *submitter, TbBuf *q) {
    if (!n) return;
    if (n->type == DOM_NODE_ELEMENT &&
        (n->tag == TAG_INPUT || n->tag == TAG_TEXTAREA || n->tag == TAG_SELECT || n->tag == TAG_BUTTON)) {
        const char *name = dom_get_attr(n, "name");
        const char *type = dom_get_attr(n, "type");
        if (!type) type = (n->tag == TAG_BUTTON) ? "submit" : "text";
        if (name && *name && !dom_has_attr(n, "disabled")) {
            bool include = true;
            const char *val = dom_input_get_value(n);
            if (tb_strcasecmp(type, "checkbox") == 0 || tb_strcasecmp(type, "radio") == 0) {
                include = dom_input_get_checked(n);
                if (!val || !*val) val = "on";
            } else if (tb_strcasecmp(type, "submit") == 0 || n->tag == TAG_BUTTON) {
                include = (n == submitter && tb_strcasecmp(type, "submit") == 0);
                if (include) {
                    val = dom_get_attr(n, "value");
                    if (!val) val = "";
                }
            } else if (tb_strcasecmp(type, "button") == 0 || tb_strcasecmp(type, "reset") == 0) {
                include = false;
            }
            if (include) {
                if (q->len > 0) tb_buf_append_char(q, '&');
                url_encode_append(q, name);
                tb_buf_append_char(q, '=');
                url_encode_append(q, val);
            }
        }
    }
    for (DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        collect_form_fields(ch, submitter, q);
    }
}

static void submit_enclosing_form(TbBrowser *b, DomNode *control) {
    DomNode *form = control;
    while (form && !(form->type == DOM_NODE_ELEMENT && form->tag == TAG_FORM)) {
        form = form->parent;
    }
    if (!form) return;

    b->active_node = form;
    if (b->vm && !js_dispatch_dom_event(b->vm, form, "submit", NULL, true)) {
        process_pending_nav(b);
        tb_browser_relayout_if_needed(b, false);
        return; /* preventDefault() handled form in JS! */
    }
    if (b->pending_nav || b->active_node != form || !b->doc) {
        process_pending_nav(b);
        tb_browser_relayout_if_needed(b, false);
        return;
    }

    const char *action = dom_get_attr(form, "action");
    const char *method = dom_get_attr(form, "method");
    bool is_post = (method && tb_strcasecmp(method, "POST") == 0);

    char target_url[1536];
    TbUrl base;
    if (tb_url_parse(b->current_url, &base)) {
        tb_url_resolve(&base, action ? action : "", target_url, sizeof(target_url));
    } else {
        snprintf(target_url, sizeof(target_url), "%s", b->current_url);
    }

    TbBuf query;
    tb_buf_init(&query);
    collect_form_fields(form, control, &query);

    if (is_post) {
        navigate_with_method(b, target_url, "POST", query.data ? query.data : "", true, true);
    } else {
        char *hmark = strchr(target_url, '#');
        if (hmark) *hmark = '\0';
        char *qmark = strchr(target_url, '?');
        if (qmark) *qmark = '\0';
        TbBuf full;
        tb_buf_init(&full);
        if (query.len > 0) tb_buf_printf(&full, "%s?%s", target_url, query.data);
        else tb_buf_append_cstr(&full, target_url);
        navigate_with_method(b, full.data, "GET", NULL, true, false);
        tb_buf_free(&full);
    }
    tb_buf_free(&query);
}

static void collect_select_opts_rec(DomNode *n, DomNodeList *out) {
    if (!n) return;
    for (DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        if (ch->type == DOM_NODE_ELEMENT) {
            if (ch->tag == TAG_OPTION) dom_nodelist_push(out, ch);
            else collect_select_opts_rec(ch, out);
        }
    }
}

static DomNode *find_labelable_descendant(DomNode *n) {
    if (!n) return NULL;
    for (DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        if (ch->type == DOM_NODE_ELEMENT) {
            if (ch->tag == TAG_INPUT || ch->tag == TAG_SELECT ||
                ch->tag == TAG_TEXTAREA || ch->tag == TAG_BUTTON) {
                return ch;
            }
            DomNode *hit = find_labelable_descendant(ch);
            if (hit) return hit;
        }
    }
    return NULL;
}

static void toggle_input_check_state(TbBrowser *b, DomNode *node) {
    const char *type = dom_get_attr(node, "type");
    if (type && tb_strcasecmp(type, "radio") == 0) {
        const char *rname = dom_get_attr(node, "name");
        if (rname && *rname && b->doc && b->doc->root) {
            DomNodeList radios;
            dom_query_selector_all(b->doc->root, "input", &radios);
            for (size_t i = 0; i < radios.count; i++) {
                const char *rn = dom_get_attr(radios.items[i], "name");
                if (rn && strcmp(rn, rname) == 0) {
                    dom_input_set_checked(radios.items[i], radios.items[i] == node);
                }
            }
            dom_nodelist_free(&radios);
        } else {
            dom_input_set_checked(node, true);
        }
    } else {
        dom_input_set_checked(node, !dom_input_get_checked(node));
    }
    b->active_node = node;
    if (b->vm) {
        js_dispatch_dom_event(b->vm, node, "click", NULL, true);
        if (b->vm && b->active_node == node && !b->pending_nav) {
            js_dispatch_dom_event(b->vm, node, "change", NULL, true);
        }
    }
    process_pending_nav(b);
    tb_browser_relayout_if_needed(b, true);
}

void tb_browser_select_set_option(TbBrowser *b, DomNode *select_node, DomNode *option_node) {
    if (!b || !b->doc || !select_node || !option_node ||
        select_node->tag != TAG_SELECT || option_node->tag != TAG_OPTION ||
        dom_has_attr(select_node, "disabled") || dom_has_attr(option_node, "disabled")) {
        return;
    }
    DomNodeList opts;
    dom_nodelist_init(&opts);
    collect_select_opts_rec(select_node, &opts);
    for (size_t i = 0; i < opts.count; i++) {
        if (opts.items[i] == option_node) dom_set_attr(opts.items[i], "selected", "");
        else dom_remove_attr(opts.items[i], "selected");
    }
    dom_nodelist_free(&opts);

    const char *ov = dom_get_attr(option_node, "value");
    if (ov) {
        dom_input_set_value(select_node, ov);
    } else {
        char *ot = dom_get_text_content(option_node);
        dom_input_set_value(select_node, ot ? ot : "");
        tb_free(ot);
    }

    b->active_node = select_node;
    if (b->vm) {
        js_dispatch_dom_event(b->vm, select_node, "input", NULL, true);
        if (b->vm && b->active_node == select_node && !b->pending_nav) {
            js_dispatch_dom_event(b->vm, select_node, "change", NULL, true);
        }
    }
    process_pending_nav(b);
    tb_browser_relayout_if_needed(b, true);
}

void tb_browser_activate_hit(TbBrowser *b, int hit_idx) {
    if (!b || !b->doc || hit_idx < 0 || hit_idx >= b->layout.hit_count) return;
    b->focused_hit = hit_idx;
    HitBox hb      = b->layout.hits[hit_idx];
    DomNode *node  = hb.node;
    if (!node || dom_has_attr(node, "disabled")) return;

    if (hb.kind == HIT_INPUT_TEXT) {
        bool was_editing = (b->editing_node == node);
        b->editing_node  = node;
        b->edit_cursor   = strlen(dom_input_get_value(node));
        if (b->vm) {
            b->vm->active_edit_node = node;
            if (!was_editing) {
                js_dispatch_dom_event(b->vm, node, "focus", NULL, false);
                process_pending_nav(b);
            }
        }
        tb_browser_relayout_if_needed(b, true);
        return;
    }

    b->editing_node = NULL;
    if (b->vm) b->vm->active_edit_node = NULL;

    if (hb.kind == HIT_CHECKBOX) {
        toggle_input_check_state(b, node);
        return;
    }

    if (hb.kind == HIT_SELECT) {
        /* Cycle through <option> descendants (headless / programmatic fallback) */
        const char *cur_v = dom_input_get_value(node);
        DomNodeList opts;
        dom_nodelist_init(&opts);
        collect_select_opts_rec(node, &opts);
        DomNode *first_opt = NULL;
        DomNode *next_opt  = NULL;
        bool saw_cur = false;
        for (size_t i = 0; i < opts.count; i++) {
            DomNode *ch = opts.items[i];
            if (dom_has_attr(ch, "disabled")) continue;
            if (!first_opt) first_opt = ch;
            const char *ov = dom_get_attr(ch, "value");
            char *ot = ov ? NULL : dom_get_text_content(ch);
            const char *eff = ov ? ov : (ot ? ot : "");
            if (saw_cur && !next_opt) {
                next_opt = ch;
            } else if (strcmp(eff, cur_v) == 0) {
                saw_cur = true;
            }
            tb_free(ot);
        }
        DomNode *pick = next_opt ? next_opt : first_opt;
        dom_nodelist_free(&opts);
        if (pick) {
            tb_browser_select_set_option(b, node, pick);
        } else {
            tb_browser_relayout_if_needed(b, true);
        }
        return;
    }

    /* Dispatch JS click event first; honor preventDefault() */
    b->active_node = node;
    bool allow_default = true;
    if (b->vm) {
        allow_default = js_dispatch_dom_event(b->vm, node, "click", NULL, true);
    }
    process_pending_nav(b);
    tb_browser_relayout_if_needed(b, false);
    if (!allow_default || b->active_node != node || !b->doc) return;

    if (node->tag == TAG_LABEL) {
        const char *for_id = dom_get_attr(node, "for");
        DomNode *ctrl = (for_id && *for_id) ? dom_get_element_by_id(b->doc->root, for_id)
                                            : find_labelable_descendant(node);
        if (ctrl && !dom_has_attr(ctrl, "disabled")) {
            int chit = layout_find_node_hit(&b->layout, ctrl);
            if (chit >= 0 && chit != hit_idx) {
                tb_browser_activate_hit(b, chit);
            } else if (ctrl->tag == TAG_INPUT) {
                const char *tp = dom_get_attr(ctrl, "type");
                if (tp && (tb_strcasecmp(tp, "checkbox") == 0 || tb_strcasecmp(tp, "radio") == 0)) {
                    toggle_input_check_state(b, ctrl);
                }
            }
        }
        return;
    }

    if (hb.kind == HIT_LINK) {
        const char *href = dom_get_attr(node, "href");
        if (href && *href) {
            char target[1536];
            TbUrl base;
            if (tb_url_parse(b->current_url, &base)) {
                tb_url_resolve(&base, href, target, sizeof(target));
            } else {
                tb_url_normalize_input(href, target, sizeof(target));
            }
            tb_browser_navigate(b, target, true);
        }
        return;
    }

    if (hb.kind == HIT_BUTTON) {
        const char *type = dom_get_attr(node, "type");
        bool is_submit = (node->tag == TAG_INPUT && type && tb_strcasecmp(type, "submit") == 0) ||
                         (node->tag == TAG_BUTTON && (!type || tb_strcasecmp(type, "submit") == 0));
        if (is_submit) {
            submit_enclosing_form(b, node);
        }
    }
}

void tb_browser_edit_key(TbBrowser *b, uint32_t cp, int special_key) {
    if (!b || !b->editing_node) return;
    DomNode *n = b->editing_node;
    if (b->vm) b->vm->active_edit_node = n;
    const char *cur = dom_input_get_value(n);
    size_t len = strlen(cur);
    if (b->edit_cursor > len) b->edit_cursor = len;

    if (special_key == TB_EDIT_LEFT) {
        if (b->edit_cursor > 0) b->edit_cursor--;
        tb_browser_relayout_if_needed(b, true);
        return;
    }
    if (special_key == TB_EDIT_RIGHT) {
        if (b->edit_cursor < len) b->edit_cursor++;
        tb_browser_relayout_if_needed(b, true);
        return;
    }
    if (special_key == TB_EDIT_UP || special_key == TB_EDIT_DOWN) {
        if (b->vm) {
            js_dispatch_dom_event(b->vm, n, "keydown",
                                  special_key == TB_EDIT_UP ? "ArrowUp" : "ArrowDown", true);
        }
        process_pending_nav(b);
        if (b->editing_node == n && b->doc) {
            b->edit_cursor = strlen(dom_input_get_value(n));
        }
        tb_browser_relayout_if_needed(b, true);
        return;
    }

    if (special_key == TB_EDIT_ENTER) { /* Enter inside <input> */
        b->active_node = n;
        bool allow = true;
        if (b->vm) allow = js_dispatch_dom_event(b->vm, n, "keydown", "Enter", true);
        process_pending_nav(b);
        if (b->editing_node == n) {
            tb_browser_stop_editing(b);
        } else {
            tb_browser_relayout_if_needed(b, true);
        }
        if (allow && b->active_node == n && b->doc && !b->pending_nav) {
            submit_enclosing_form(b, n);
        }
        return;
    }

    char key_str[24] = "";
    if (special_key == TB_EDIT_BACKSPACE) {
        strcpy(key_str, "Backspace");
    } else if (special_key == TB_EDIT_DELETE) {
        strcpy(key_str, "Delete");
    } else if ((cp >= 32 && cp != 127) || (cp == '\n' && n->tag == TAG_TEXTAREA)) {
        size_t un = tb_utf8_encode(cp, key_str);
        key_str[un] = '\0';
    } else {
        return;
    }

    b->active_node = n;
    bool allow_kd = true;
    if (b->vm && key_str[0]) {
        allow_kd = js_dispatch_dom_event(b->vm, n, "keydown", key_str, true);
    }
    process_pending_nav(b);
    if (!allow_kd || b->editing_node != n || b->active_node != n || !b->doc) {
        tb_browser_relayout_if_needed(b, true);
        return;
    }

    /* Re-fetch current value in case keydown handler mutated it */
    cur = dom_input_get_value(n);
    len = strlen(cur);
    if (b->edit_cursor > len) b->edit_cursor = len;

    TbBuf nb;
    tb_buf_init(&nb);
    bool changed = false;
    size_t cpos = b->edit_cursor;

    if (special_key == TB_EDIT_BACKSPACE) {
        if (cpos > 0) {
            size_t prev = cpos - 1;
            while (prev > 0 && ((unsigned char)cur[prev] & 0xC0) == 0x80) prev--;
            tb_buf_append(&nb, cur, prev);
            tb_buf_append_cstr(&nb, cur + cpos);
            b->edit_cursor = prev;
            changed = true;
        }
    } else if (special_key == TB_EDIT_DELETE) {
        if (cpos < len) {
            size_t next = cpos + 1;
            while (next < len && ((unsigned char)cur[next] & 0xC0) == 0x80) next++;
            tb_buf_append(&nb, cur, cpos);
            tb_buf_append_cstr(&nb, cur + next);
            changed = true;
        }
    } else {
        tb_buf_append(&nb, cur, cpos);
        tb_buf_append_cstr(&nb, key_str);
        tb_buf_append_cstr(&nb, cur + cpos);
        b->edit_cursor = cpos + strlen(key_str);
        changed = true;
    }

    if (changed) {
        dom_input_set_value(n, nb.data ? nb.data : "");
        if (b->vm) {
            js_dispatch_dom_event(b->vm, n, "input", NULL, true);
            if (b->vm && b->editing_node == n && !b->pending_nav) {
                js_dispatch_dom_event(b->vm, n, "keyup", key_str, true);
            }
        }
        process_pending_nav(b);
    }
    tb_buf_free(&nb);
    tb_browser_relayout_if_needed(b, true);
}

void tb_browser_stop_editing(TbBrowser *b) {
    if (!b || !b->editing_node) return;
    DomNode *n = b->editing_node;
    b->editing_node = NULL;
    if (b->vm) {
        b->vm->active_edit_node = NULL;
        js_dispatch_dom_event(b->vm, n, "change", NULL, true);
        if (b->vm && b->doc && !b->pending_nav) {
            js_dispatch_dom_event(b->vm, n, "blur", NULL, false);
        }
    }
    process_pending_nav(b);
    tb_browser_relayout_if_needed(b, true);
}

bool tb_browser_eval_repl(TbBrowser *b, const char *js_code) {
    if (!b || !b->vm || !js_code) return false;
    TbBuf cmd_log;
    tb_buf_init(&cmd_log);
    tb_buf_printf(&cmd_log, "› %s", js_code);
    tb_browser_log(b, JS_LOG_INFO, cmd_log.data);
    tb_buf_free(&cmd_log);

    JsVal res = js_undefined();
    bool ok   = js_eval(b->vm, js_code, strlen(js_code), &res);
    if (ok) {
        TbBuf out;
        tb_buf_init(&out);
        tb_buf_append_cstr(&out, "← ");
        js_val_format(b->vm, res, &out, 0);
        tb_browser_log(b, JS_LOG_INFO, out.data);
        tb_buf_free(&out);
    }
    process_pending_nav(b);
    tb_browser_relayout_if_needed(b, false);
    return ok;
}

void tb_browser_force_gc(TbBrowser *b) {
    size_t swept = (b && b->vm) ? js_gc_collect(b->vm) : 0;
    tb_mem_trim();
    if (b) {
        TbMemStats ms;
        tb_mem_stats(&ms);
        snprintf(b->status_msg, sizeof(b->status_msg),
                 "GC swept %zu JS objects | VmRSS: %.2f MB (RssAnon: %zu KB)",
                 swept, (double)ms.vm_rss_kb / 1024.0, ms.rss_anon_kb);
    }
}
