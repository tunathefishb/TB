#include "layout.h"

void layout_init(LayoutDoc *ld) {
    memset(ld, 0, sizeof(*ld));
    tb_arena_init(&ld->arena, 16384);
}

void layout_free(LayoutDoc *ld) {
    if (!ld) return;
    tb_arena_destroy(&ld->arena);
    tb_free(ld->lines);
    tb_free(ld->hits);
    memset(ld, 0, sizeof(*ld));
}

typedef struct {
    CssColor fg;
    CssColor bg;
    uint8_t  bold : 1;
    uint8_t  italic : 1;
    uint8_t  underline : 1;
    uint8_t  strike : 1;
    uint8_t  text_transform;
    int      hit_index;
} PenStyle;

typedef struct {
    CssColor border_fg;
    CssColor fill_bg;
    int      left_col;
    int      right_col;
    bool     has_border;
    bool     is_quote;
} BoxDecor;

typedef struct {
    LayoutDoc *ld;
    DomNode   *editing_node;
    size_t     edit_cursor;

    int        left_margin;
    int        right_limit;
    int        cur_line;
    int        cur_col;
    bool       at_line_start;
    bool       in_table_cell;
    bool       in_inline;
    uint8_t    text_align;
    int        pending_blank_lines;

    BoxDecor   decors[16];
    int        decor_depth;
    bool       after_list_marker;
} LayoutCtx;

static int utf8_display_width(const char *s, size_t len) {
    int w = 0;
    size_t i = 0;
    while (i < len) {
        uint32_t cp = 0;
        size_t n = tb_utf8_decode(s + i, len - i, &cp);
        if (n == 0) break;
        w += tb_unicode_width(cp);
        i += n;
    }
    return w;
}

static int ensure_line(LayoutDoc *ld, int idx) {
    while (idx >= ld->line_cap) {
        int ncap = ld->line_cap ? ld->line_cap * 2 : 128;
        LayoutLine *nl = (LayoutLine *)tb_realloc(ld->lines, (size_t)ncap * sizeof(LayoutLine));
        if (!nl) return ld->line_count > 0 ? ld->line_count - 1 : 0;
        memset(nl + ld->line_cap, 0, (size_t)(ncap - ld->line_cap) * sizeof(LayoutLine));
        ld->lines    = nl;
        ld->line_cap = ncap;
    }
    if (idx >= ld->line_count) {
        ld->line_count = idx + 1;
    }
    return idx;
}

static int add_hit(LayoutDoc *ld, int line_y, int col_start, int col_end,
                   HitKind kind, DomNode *node) {
    if (ld->hit_count >= ld->hit_cap) {
        int ncap = ld->hit_cap ? ld->hit_cap * 2 : 32;
        HitBox *nh = (HitBox *)tb_realloc(ld->hits, (size_t)ncap * sizeof(HitBox));
        if (!nh) return -1;
        ld->hits    = nh;
        ld->hit_cap = ncap;
    }
    int idx = ld->hit_count++;
    ld->hits[idx].line_y    = line_y;
    ld->hits[idx].col_start = col_start;
    ld->hits[idx].col_end   = col_end;
    ld->hits[idx].kind      = kind;
    ld->hits[idx].node      = node;
    return idx;
}

static void append_span_raw(LayoutDoc *ld, int line_idx, int col, const char *text,
                            size_t byte_len, int width, PenStyle pen) {
    if (byte_len == 0 || width <= 0) return;
    line_idx = ensure_line(ld, line_idx);
    LayoutLine *ln = &ld->lines[line_idx];

    LayoutSpan *sp = (LayoutSpan *)tb_arena_alloc(&ld->arena, sizeof(LayoutSpan));
    char *copy     = tb_arena_strndup(&ld->arena, text, byte_len);
    if (!sp || !copy) return;

    if (pen.text_transform == CSS_TRANSFORM_UPPER) {
        for (size_t i = 0; i < byte_len; i++) copy[i] = tb_toupper(copy[i]);
    } else if (pen.text_transform == CSS_TRANSFORM_LOWER) {
        for (size_t i = 0; i < byte_len; i++) copy[i] = tb_tolower(copy[i]);
    }

    sp->col       = col;
    sp->width     = width;
    sp->text      = copy;
    sp->byte_len  = (uint32_t)byte_len;
    sp->fg        = pen.fg;
    sp->bg        = pen.bg;
    sp->bold      = pen.bold;
    sp->italic    = pen.italic;
    sp->underline = pen.underline;
    sp->strike    = pen.strike;
    sp->hit_index = pen.hit_index;
    sp->next      = NULL;

    /* Insert ordered by column (side borders may be stamped after content) */
    if (!ln->first_span || col >= ln->last_span->col) {
        if (!ln->first_span) ln->first_span = sp;
        else ln->last_span->next = sp;
        ln->last_span = sp;
    } else {
        LayoutSpan **prev = &ln->first_span;
        LayoutSpan *cur   = ln->first_span;
        while (cur && cur->col <= col) {
            prev = &cur->next;
            cur  = cur->next;
        }
        sp->next = cur;
        *prev    = sp;
    }

    if (pen.hit_index >= 0 && pen.hit_index < ld->hit_count) {
        HitBox *hb = &ld->hits[pen.hit_index];
        if (hb->line_y < 0) {
            hb->line_y    = line_idx;
            hb->col_start = col;
            hb->col_end   = col + width;
        } else if (hb->line_y == line_idx) {
            if (col < hb->col_start) hb->col_start = col;
            if (col + width > hb->col_end) hb->col_end = col + width;
        }
    }
}

static void stamp_line_decors(LayoutCtx *ctx, int line_idx) {
    ensure_line(ctx->ld, line_idx);
    LayoutLine *ln = &ctx->ld->lines[line_idx];
    for (int i = 0; i < ctx->decor_depth; i++) {
        const BoxDecor *d = &ctx->decors[i];
        if (d->fill_bg.mode == CSS_COLOR_RGB) {
            ln->fill_bg    = d->fill_bg;
            ln->fill_start = d->left_col;
            ln->fill_end   = d->right_col;
        }
        PenStyle bp;
        memset(&bp, 0, sizeof(bp));
        bp.fg        = d->border_fg;
        bp.bg        = d->fill_bg;
        bp.hit_index = -1;
        if (d->has_border) {
            append_span_raw(ctx->ld, line_idx, d->left_col, "│", 3, 1, bp);
            if (d->right_col > d->left_col) {
                append_span_raw(ctx->ld, line_idx, d->right_col, "│", 3, 1, bp);
            }
        } else if (d->is_quote) {
            append_span_raw(ctx->ld, line_idx, d->left_col, "▎", 3, 1, bp);
        }
    }
}

static void align_finished_line(LayoutCtx *ctx, int line_idx) {
    if (ctx->text_align == CSS_ALIGN_LEFT || line_idx < 0 || line_idx >= ctx->ld->line_count) return;
    int avail = ctx->right_limit - ctx->left_margin;
    int used  = ctx->cur_col - ctx->left_margin;
    if (used <= 0 || used >= avail) return;
    int shift = (ctx->text_align == CSS_ALIGN_CENTER) ? (avail - used) / 2 : (avail - used);
    if (shift <= 0) return;

    LayoutLine *ln = &ctx->ld->lines[line_idx];
    int last_hit = -1;
    for (LayoutSpan *sp = ln->first_span; sp; sp = sp->next) {
        if (sp->col >= ctx->left_margin && sp->col < ctx->right_limit) {
            sp->col += shift;
            if (sp->hit_index >= 0 && sp->hit_index < ctx->ld->hit_count &&
                sp->hit_index != last_hit) {
                HitBox *hb = &ctx->ld->hits[sp->hit_index];
                if (hb->line_y == line_idx) {
                    hb->col_start += shift;
                    hb->col_end   += shift;
                    last_hit = sp->hit_index;
                }
            }
        }
    }
}

static void newline(LayoutCtx *ctx) {
    ctx->after_list_marker = false;
    if (!ctx->at_line_start) {
        align_finished_line(ctx, ctx->cur_line);
        ctx->cur_line++;
        ctx->cur_col       = ctx->left_margin;
        ctx->at_line_start = true;
    }
}

static void flush_pending_blanks(LayoutCtx *ctx) {
    if (ctx->in_table_cell) {
        ctx->pending_blank_lines = 0;
        return;
    }
    while (ctx->pending_blank_lines > 0) {
        if (ctx->cur_line > 0 || !ctx->at_line_start) {
            newline(ctx);
            stamp_line_decors(ctx, ctx->cur_line);
            ctx->cur_line++;
            ctx->cur_col       = ctx->left_margin;
            ctx->at_line_start = true;
        }
        ctx->pending_blank_lines--;
    }
}

static void start_content_on_line(LayoutCtx *ctx) {
    ctx->after_list_marker = false;
    flush_pending_blanks(ctx);
    if (ctx->at_line_start) {
        stamp_line_decors(ctx, ctx->cur_line);
        ctx->cur_col       = ctx->left_margin;
        ctx->at_line_start = false;
    }
}

static void emit_inline_text(LayoutCtx *ctx, const char *text, size_t len,
                             PenStyle pen, bool preformatted) {
    if (!text || len == 0) return;

    if (preformatted) {
        size_t pos = 0;
        while (pos < len) {
            const char *nl = memchr(text + pos, '\n', len - pos);
            size_t seg_len = nl ? (size_t)(nl - (text + pos)) : (len - pos);
            if (seg_len > 0 && text[pos + seg_len - 1] == '\r') seg_len--;
            start_content_on_line(ctx);

            /* Emit slice clipped/wrapped to right_limit */
            size_t i = 0;
            while (i < seg_len) {
                size_t chunk_start = i;
                int chunk_w = 0;
                int avail = ctx->right_limit - ctx->cur_col;
                if (avail < 1) avail = 1;
                while (i < seg_len) {
                    uint32_t cp = 0;
                    size_t cn = tb_utf8_decode(text + pos + i, seg_len - i, &cp);
                    if (cn == 0) break;
                    int cw = (cp == '\t') ? 4 : tb_unicode_width(cp);
                    if (chunk_w + cw > avail && chunk_w > 0) break;
                    chunk_w += cw;
                    i += cn;
                }
                if (i > chunk_start) {
                    append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col,
                                    text + pos + chunk_start, i - chunk_start, chunk_w, pen);
                    ctx->cur_col += chunk_w;
                }
                if (i < seg_len) {
                    newline(ctx);
                    start_content_on_line(ctx);
                }
            }
            if (nl) {
                if (ctx->at_line_start) start_content_on_line(ctx);
                newline(ctx);
                pos = (size_t)(nl - text) + 1;
            } else {
                break;
            }
        }
        return;
    }

    /* Normal whitespace-collapsing word-wrap */
    size_t i = 0;
    while (i < len) {
        if (tb_isspace(text[i])) {
            while (i < len && tb_isspace(text[i])) i++;
            if (!ctx->at_line_start && ctx->cur_col > ctx->left_margin &&
                ctx->cur_col < ctx->right_limit) {
                append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col, " ", 1, 1, pen);
                ctx->cur_col += 1;
            }
            continue;
        }
        size_t wstart = i;
        while (i < len && !tb_isspace(text[i])) i++;
        size_t wlen = i - wstart;
        int ww      = utf8_display_width(text + wstart, wlen);
        int line_max = ctx->right_limit - ctx->left_margin;
        if (line_max < 4) line_max = 4;

        if (!ctx->at_line_start && ctx->cur_col > ctx->left_margin &&
            ctx->cur_col + ww > ctx->right_limit) {
            newline(ctx);
        }

        /* Handle words wider than the entire available line width */
        size_t woff = 0;
        while (woff < wlen) {
            start_content_on_line(ctx);
            int avail = ctx->right_limit - ctx->cur_col;
            if (avail < 1) avail = 1;
            if (ww <= avail && woff == 0) {
                append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col,
                                text + wstart, wlen, ww, pen);
                ctx->cur_col += ww;
                break;
            }
            size_t sub_end = woff;
            int sub_w = 0;
            while (sub_end < wlen) {
                uint32_t cp = 0;
                size_t cn = tb_utf8_decode(text + wstart + sub_end, wlen - sub_end, &cp);
                if (cn == 0) break;
                int cw = tb_unicode_width(cp);
                if (sub_w + cw > avail && sub_w > 0) break;
                sub_w   += cw;
                sub_end += cn;
            }
            append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col,
                            text + wstart + woff, sub_end - woff, sub_w, pen);
            ctx->cur_col += sub_w;
            woff = sub_end;
            if (woff < wlen) newline(ctx);
        }
    }
}

static bool node_has_click_handler(const DomNode *n) {
    if (!n || n->type != DOM_NODE_ELEMENT) return false;
    if (dom_has_attr(n, "onclick")) return true;
    if (n->tag == TAG_LABEL && dom_has_attr(n, "for")) return true;
    for (const DomListener *ls = n->listeners; ls; ls = ls->next) {
        if (strcmp(ls->type, "click") == 0) return true;
    }
    return false;
}

static PenStyle pen_from_node(const DomNode *n, PenStyle parent_pen, int hit_idx) {
    PenStyle p = parent_pen;
    const CssStyle *st = &n->style;
    if (st->bg_set && st->bg.mode == CSS_COLOR_RGB && st->display == CSS_DISP_INLINE) {
        if ((int)st->bg.r + (int)st->bg.g + (int)st->bg.b <= 600) {
            p.bg = st->bg;
        }
    }
    if (st->fg_set && st->fg.mode == CSS_COLOR_RGB) {
        int luma = ((int)st->fg.r * 30 + (int)st->fg.g * 59 + (int)st->fg.b * 11) / 100;
        if (luma < 85 && p.bg.mode != CSS_COLOR_RGB) {
            p.fg = (n->tag == TAG_A) ? css_rgb(56, 189, 248) : css_rgb(226, 232, 240);
        } else {
            p.fg = st->fg;
        }
    }
    if (st->bold) p.bold = 1;
    if (st->italic) p.italic = 1;
    if (st->underline) p.underline = 1;
    if (st->strike) p.strike = 1;
    if (st->text_transform) p.text_transform = st->text_transform;
    if (hit_idx >= 0) p.hit_index = hit_idx;
    return p;
}

static void draw_horiz_border(LayoutCtx *ctx, int left_col, int right_col,
                              const char *lch, const char *rch, CssColor fg, CssColor bg) {
    if (right_col <= left_col) return;
    newline(ctx);
    flush_pending_blanks(ctx);
    stamp_line_decors(ctx, ctx->cur_line);

    PenStyle bp;
    memset(&bp, 0, sizeof(bp));
    bp.fg        = fg.mode == CSS_COLOR_RGB ? fg : css_rgb(71, 85, 105);
    bp.bg        = bg;
    bp.hit_index = -1;

    TbBuf b;
    tb_buf_init(&b);
    tb_buf_append_cstr(&b, lch);
    int inner = right_col - left_col - 1;
    for (int i = 0; i < inner; i++) tb_buf_append_cstr(&b, "─");
    tb_buf_append_cstr(&b, rch);

    append_span_raw(ctx->ld, ctx->cur_line, left_col, b.data, b.len, right_col - left_col + 1, bp);
    tb_buf_free(&b);

    ctx->cur_line++;
    ctx->cur_col       = ctx->left_margin;
    ctx->at_line_start = true;
}

static void layout_node(LayoutCtx *ctx, DomNode *node, PenStyle parent_pen, int list_ord);

static bool node_box_hidden(const DomNode *n) {
    if (!n || n->type != DOM_NODE_ELEMENT) return false;
    const CssStyle *st = &n->style;
    if (st->display == CSS_DISP_NONE) return true;
    if (st->zero_height && st->overflow_hidden) return true;
    if (st->opacity_zero && (st->position == 1 || st->position == 2) && n->tag != TAG_SELECT) return true;
    if (css_style_is_sr_hidden(st)) return true;
    return false;
}

static bool subtree_has_visible_element(const DomNode *n) {
    if (!n || n->type != DOM_NODE_ELEMENT) return false;
    if (node_box_hidden(n)) return false;
    if (!n->style.visibility_hidden) return true;
    for (const DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        if (subtree_has_visible_element(ch)) return true;
    }
    return false;
}

static void normalize_inline_label(const char *raw, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!raw) return;
    size_t r = 0, w = 0;
    while (raw[r] && tb_isspace(raw[r])) r++;
    while (raw[r] && w + 1 < cap) {
        if (tb_isspace(raw[r])) {
            while (raw[r] && tb_isspace(raw[r])) r++;
            if (raw[r] && w + 1 < cap) out[w++] = ' ';
        } else {
            out[w++] = raw[r++];
        }
    }
    out[w] = '\0';
}

static void collect_strictly_visible_text(const DomNode *n, bool is_root, TbBuf *b) {
    if (!n || n->type == DOM_NODE_COMMENT) return;
    if (n->type == DOM_NODE_TEXT) {
        if (n->parent && n->parent->style.visibility_hidden) return;
        if (n->text) tb_buf_append_cstr(b, n->text);
        return;
    }
    if (n->type == DOM_NODE_ELEMENT && !is_root && node_box_hidden(n)) return;
    for (const DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        collect_strictly_visible_text(ch, false, b);
    }
}

static bool get_button_label(const DomNode *n, char *out, size_t cap) {
    out[0] = '\0';
    /* Prefer visually unclipped text so icon+text buttons omit .sr-only icon labels */
    TbBuf vis;
    tb_buf_init(&vis);
    collect_strictly_visible_text(n, true, &vis);
    if (vis.data) normalize_inline_label(vis.data, out, cap);
    tb_buf_free(&vis);

    /* Fall back to innerText for icon-only buttons whose label lives in .sr-only */
    if (!out[0]) {
        char *lbl = dom_get_inner_text(n);
        if (lbl) {
            normalize_inline_label(lbl, out, cap);
            tb_free(lbl);
        }
    }
    if (!out[0]) {
        const char *aria = dom_get_attr(n, "aria-label");
        if (aria && *aria) normalize_inline_label(aria, out, cap);
    }
    if (!out[0]) {
        const char *title = dom_get_attr(n, "title");
        if (title && *title) normalize_inline_label(title, out, cap);
    }
    if (!out[0]) {
        const char *type = dom_get_attr(n, "type");
        bool is_submit = (!type || tb_strcasecmp(type, "submit") == 0);
        if (is_submit || node_has_click_handler(n)) {
            snprintf(out, cap, "%s", is_submit ? "Submit" : "Button");
        }
    }
    return out[0] != '\0';
}

static void match_select_opt_rec(const DomNode *cur, const char *val,
                                 const DomNode **first_opt, const DomNode **matched) {
    for (const DomNode *ch = cur ? cur->first_child : NULL; ch && !*matched; ch = ch->next_sibling) {
        if (ch->type != DOM_NODE_ELEMENT) continue;
        if (ch->tag == TAG_OPTION) {
            if (!*first_opt) *first_opt = ch;
            const char *ov = dom_get_attr(ch, "value");
            if (ov) {
                if (val && strcmp(ov, val) == 0) { *matched = ch; return; }
            } else {
                char *ot = dom_get_text_content(ch);
                if (ot && val && strcmp(ot, val) == 0) {
                    *matched = ch;
                    tb_free(ot);
                    return;
                }
                tb_free(ot);
            }
        } else {
            match_select_opt_rec(ch, val, first_opt, matched);
        }
    }
}

static void get_select_display_label(DomNode *node, char *out, size_t cap) {
    out[0] = '\0';
    const char *val = dom_input_get_value(node);
    const DomNode *matched = NULL;
    const DomNode *first_opt = NULL;
    match_select_opt_rec(node, val, &first_opt, &matched);
    const DomNode *pick = matched ? matched : first_opt;
    if (pick) {
        char *ot = dom_get_text_content(pick);
        if (ot) {
            normalize_inline_label(ot, out, cap);
            tb_free(ot);
        }
    }
    if (!out[0] && val && *val) {
        normalize_inline_label(val, out, cap);
    }
    if (!out[0]) {
        snprintf(out, cap, "Select");
    }
}

/* Table layout: auto-sizes columns and renders crisp Unicode grid */
static void collect_table_rows(DomNode *n, DomNode **rows, int *nrow, int max_rows) {
    if (!n || *nrow >= max_rows) return;
    if (n->type == DOM_NODE_ELEMENT && !subtree_has_visible_element(n)) return;
    if (n->type == DOM_NODE_ELEMENT && n->tag == TAG_TR) {
        rows[(*nrow)++] = n;
        return;
    }
    for (DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        collect_table_rows(ch, rows, nrow, max_rows);
    }
}

static void measure_cell_rec(const DomNode *n, bool is_root, int *cur_w, int *max_w,
                             bool *prev_space, bool *prev_hit) {
    if (!n || n->type == DOM_NODE_COMMENT) return;
    if (n->type == DOM_NODE_TEXT) {
        if (n->parent && n->parent->style.visibility_hidden) return;
        const char *t = n->text ? n->text : "";
        size_t i = 0, len = strlen(t);
        while (i < len) {
            if (tb_isspace(t[i])) {
                while (i < len && tb_isspace(t[i])) i++;
                if (*cur_w > 0 && !*prev_space) {
                    *cur_w += 1;
                    *prev_space = true;
                }
                continue;
            }
            size_t ws = i;
            while (i < len && !tb_isspace(t[i])) i++;
            *cur_w += utf8_display_width(t + ws, i - ws);
            *prev_space = false;
            *prev_hit   = false;
            if (*cur_w > *max_w) *max_w = *cur_w;
        }
        return;
    }
    if (n->type != DOM_NODE_ELEMENT) return;
    if (!subtree_has_visible_element(n) || n->tag == TAG_SCRIPT ||
        n->tag == TAG_STYLE || n->tag == TAG_NOSCRIPT || n->tag == TAG_HEAD ||
        dom_has_attr(n, "hidden")) {
        return;
    }
    if (n->tag == TAG_BR) {
        if (*cur_w > *max_w) *max_w = *cur_w;
        *cur_w = 0;
        *prev_space = true;
        *prev_hit   = false;
        return;
    }
    if (n->tag == TAG_IMG) {
        if (n->style.visibility_hidden) return;
        const char *alt = dom_get_attr(n, "alt");
        if (alt && *alt) {
            *cur_w += utf8_display_width(alt, strlen(alt)) + 4;
            *prev_space = false;
            *prev_hit   = false;
            if (*cur_w > *max_w) *max_w = *cur_w;
        }
        return;
    }
    if (n->tag == TAG_BUTTON || n->tag == TAG_INPUT ||
        n->tag == TAG_SELECT || n->tag == TAG_TEXTAREA) {
        if (n->style.visibility_hidden) return;
        int cw = 0;
        if (n->tag == TAG_BUTTON) {
            char lbl[160];
            if (!get_button_label(n, lbl, sizeof(lbl))) return;
            cw = utf8_display_width(lbl, strlen(lbl)) + 4;
        } else if (n->tag == TAG_SELECT) {
            char slbl[160];
            get_select_display_label((DomNode *)n, slbl, sizeof(slbl));
            cw = utf8_display_width(slbl, strlen(slbl)) + 6;
        } else {
            const char *type = (n->tag == TAG_TEXTAREA) ? "textarea" : dom_get_attr(n, "type");
            if (!type || !*type) type = "text";
            if (tb_strcasecmp(type, "button") == 0 ||
                tb_strcasecmp(type, "submit") == 0 ||
                tb_strcasecmp(type, "reset") == 0) {
                char vbuf[160];
                const char *v = dom_get_attr(n, "value");
                normalize_inline_label(v ? v : "", vbuf, sizeof(vbuf));
                if (!vbuf[0]) snprintf(vbuf, sizeof(vbuf), "%s", (tb_strcasecmp(type, "submit") == 0) ? "Submit" : "Button");
                cw = utf8_display_width(vbuf, strlen(vbuf)) + 4;
            } else if (tb_strcasecmp(type, "checkbox") == 0 ||
                       tb_strcasecmp(type, "radio") == 0) {
                cw = 3;
            } else {
                cw = 26;
                const char *sz_attr = dom_get_attr(n, "size");
                if (sz_attr && atoi(sz_attr) > 4 && atoi(sz_attr) < 60) cw = atoi(sz_attr) + 2;
            }
        }
        if (*prev_hit && !*prev_space) *cur_w += 1;
        *cur_w += cw;
        *prev_space = false;
        *prev_hit   = true;
        if (*cur_w > *max_w) *max_w = *cur_w;
        return;
    }

    bool is_block = !is_root && n->tag != TAG_SPAN &&
                    (n->style.display == CSS_DISP_BLOCK ||
                     n->style.display == CSS_DISP_LIST_ITEM ||
                     n->style.display == CSS_DISP_FLEX ||
                     n->style.display == CSS_DISP_TABLE);
    if (is_block && *cur_w > 0) {
        if (*cur_w > *max_w) *max_w = *cur_w;
        *cur_w = 0;
        *prev_space = true;
        *prev_hit   = false;
    }

    bool is_link = (n->tag == TAG_A && dom_has_attr(n, "href")) || node_has_click_handler(n);
    if (is_link && *prev_hit && !*prev_space) {
        *cur_w += 1;
    }
    int pad_l = n->style.margin_left + n->style.padding_left;
    int pad_r = n->style.margin_right + n->style.padding_right;
    if (pad_l > 0) {
        *cur_w += pad_l;
        *prev_space = true;
    }
    for (const DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
        measure_cell_rec(ch, false, cur_w, max_w, prev_space, prev_hit);
    }
    if (pad_r > 0 && *cur_w > 0) {
        *cur_w += pad_r;
        *prev_space = true;
    }
    if (is_link) *prev_hit = true;
    if (*cur_w > *max_w) *max_w = *cur_w;
    if (is_block) {
        *cur_w = 0;
        *prev_space = true;
        *prev_hit   = false;
    }
}

static int measure_cell_width(const DomNode *cell) {
    int cur_w = 0, max_w = 0;
    bool prev_space = true, prev_hit = false;
    measure_cell_rec(cell, true, &cur_w, &max_w, &prev_space, &prev_hit);
    return max_w;
}

static void layout_table(LayoutCtx *ctx, DomNode *table_node, PenStyle parent_pen) {
    DomNode **rows = (DomNode **)tb_malloc(1024 * sizeof(DomNode *));
    if (!rows) return;
    int nrow = 0;
    collect_table_rows(table_node, rows, &nrow, 1024);
    if (nrow == 0) {
        tb_free(rows);
        return;
    }

    int ncols = 0;
    int col_w[32] = {0};
    for (int r = 0; r < nrow; r++) {
        int c = 0;
        for (DomNode *cell = rows[r]->first_child; cell && c < 32; cell = cell->next_sibling) {
            if (cell->type != DOM_NODE_ELEMENT ||
                (cell->tag != TAG_TD && cell->tag != TAG_TH)) continue;
            int w = measure_cell_width(cell);
            if (w > col_w[c]) col_w[c] = w;
            c++;
        }
        if (c > ncols) ncols = c;
    }
    if (ncols == 0) {
        tb_free(rows);
        return;
    }

    int avail = ctx->right_limit - ctx->left_margin - (ncols * 3 + 1);
    if (avail < ncols * 3) avail = ncols * 3;
    int total_w = 0;
    for (int c = 0; c < ncols; c++) {
        if (col_w[c] < 3) col_w[c] = 3;
        total_w += col_w[c];
    }
    while (total_w > avail) {
        int widest = 0;
        for (int c = 1; c < ncols; c++) {
            if (col_w[c] > col_w[widest]) widest = c;
        }
        if (col_w[widest] <= 4) break;
        col_w[widest]--;
        total_w--;
    }

    newline(ctx);
    flush_pending_blanks(ctx);

    PenStyle grid_pen = parent_pen;
    grid_pen.fg        = css_rgb(100, 116, 139);
    grid_pen.bold      = 0;
    grid_pen.underline = 0;
    grid_pen.hit_index = -1;

    int saved_left      = ctx->left_margin;
    int saved_right     = ctx->right_limit;
    uint8_t saved_align = ctx->text_align;
    bool saved_in_cell  = ctx->in_table_cell;
    bool saved_in_inl   = ctx->in_inline;

    int grid_w     = total_w + ncols * 3 + 1;
    int line_avail = saved_right - saved_left;
    uint8_t tbl_align = (table_node->style.text_align != CSS_ALIGN_LEFT)
                            ? table_node->style.text_align
                            : saved_align;
    int table_left = saved_left;
    if (grid_w < line_avail) {
        if (tbl_align == CSS_ALIGN_CENTER) table_left += (line_avail - grid_w) / 2;
        else if (tbl_align == CSS_ALIGN_RIGHT) table_left += (line_avail - grid_w);
    }

    /* Helper to draw table horizontal divider */
    for (int r = 0; r <= nrow; r++) {
        bool is_top = (r == 0);
        bool is_bot = (r == nrow);
        bool draw_div = is_top || is_bot || (r == 1 && rows[0]->first_child && rows[0]->first_child->tag == TAG_TH);
        if (draw_div) {
            TbBuf div;
            tb_buf_init(&div);
            tb_buf_append_cstr(&div, is_top ? "┌" : (is_bot ? "└" : "├"));
            int dw = 1;
            for (int c = 0; c < ncols; c++) {
                for (int k = 0; k < col_w[c] + 2; k++) { tb_buf_append_cstr(&div, "─"); dw++; }
                if (c + 1 < ncols) {
                    tb_buf_append_cstr(&div, is_top ? "┬" : (is_bot ? "┴" : "┼"));
                    dw++;
                }
            }
            tb_buf_append_cstr(&div, is_top ? "┐" : (is_bot ? "┘" : "┤"));
            dw++;

            stamp_line_decors(ctx, ctx->cur_line);
            append_span_raw(ctx->ld, ctx->cur_line, table_left, div.data, div.len, dw, grid_pen);
            tb_buf_free(&div);
            ctx->cur_line++;
            ctx->at_line_start = true;
        }
        if (is_bot) break;

        /* Lay out each cell in this row within its column [cell_left, cell_left + cw) */
        int row_start_line   = ctx->cur_line;
        int max_row_end_line = row_start_line + 1;
        int saved_decors     = ctx->decor_depth;
        BoxDecor saved_decor_arr[16];
        memcpy(saved_decor_arr, ctx->decors, sizeof(saved_decor_arr));
        ctx->decor_depth     = 0;
        ctx->in_table_cell   = true;
        ctx->in_inline       = false;

        int cell_x = table_left + 2;
        DomNode *cell = rows[r]->first_child;
        for (int c = 0; c < ncols; c++) {
            while (cell && (cell->type != DOM_NODE_ELEMENT ||
                            (cell->tag != TAG_TD && cell->tag != TAG_TH))) {
                cell = cell->next_sibling;
            }
            int cw = col_w[c];
            if (cell && subtree_has_visible_element(cell)) {
                ctx->cur_line            = row_start_line;
                ctx->left_margin         = cell_x;
                ctx->right_limit         = cell_x + cw;
                ctx->cur_col             = cell_x;
                ctx->at_line_start       = true;
                ctx->text_align          = cell->style.text_align;
                ctx->pending_blank_lines = 0;
                ctx->in_inline           = false;

                int cell_hit = -1;
                if (node_has_click_handler(cell)) {
                    cell_hit = add_hit(ctx->ld, -1, 0, 0, HIT_CLICKABLE, cell);
                }
                PenStyle cell_pen = pen_from_node(cell, parent_pen, cell_hit);
                for (DomNode *ch = cell->first_child; ch; ch = ch->next_sibling) {
                    layout_node(ctx, ch, cell_pen, 0);
                }
                newline(ctx);
                ctx->pending_blank_lines = 0;

                int cell_end = (ctx->cur_line > row_start_line) ? ctx->cur_line : (row_start_line + 1);
                cell->box_x = (int16_t)cell_x;
                cell->box_y = (int32_t)row_start_line;
                cell->box_w = (int16_t)cw;
                cell->box_h = (int32_t)(cell_end - row_start_line);
                if (cell_end > max_row_end_line) max_row_end_line = cell_end;
            }
            if (cell) cell = cell->next_sibling;
            cell_x += cw + 3;
        }
        rows[r]->box_x = (int16_t)table_left;
        rows[r]->box_y = (int32_t)row_start_line;
        rows[r]->box_w = (int16_t)grid_w;
        rows[r]->box_h = (int32_t)(max_row_end_line - row_start_line);

        memcpy(ctx->decors, saved_decor_arr, sizeof(saved_decor_arr));
        ctx->decor_depth   = saved_decors;
        ctx->in_table_cell = saved_in_cell;
        ctx->in_inline     = saved_in_inl;
        ctx->left_margin   = saved_left;
        ctx->right_limit   = saved_right;
        ctx->text_align    = saved_align;

        /* Stamp outer decors and vertical table borders across all lines of this row */
        for (int ly = row_start_line; ly < max_row_end_line; ly++) {
            stamp_line_decors(ctx, ly);
            int bx = table_left;
            append_span_raw(ctx->ld, ly, bx, "│", 3, 1, grid_pen);
            bx += 2;
            for (int c = 0; c < ncols; c++) {
                bx += col_w[c] + 1;
                append_span_raw(ctx->ld, ly, bx, "│", 3, 1, grid_pen);
                bx += 2;
            }
        }

        ctx->cur_line      = max_row_end_line;
        ctx->cur_col       = saved_left;
        ctx->at_line_start = true;
    }

    if (table_node->style.margin_bottom > ctx->pending_blank_lines) {
        ctx->pending_blank_lines = table_node->style.margin_bottom;
    }
    tb_free(rows);
}

static void ensure_adjacent_hit_gap(LayoutCtx *ctx, int my_hit_idx, int next_w) {
    if (ctx->at_line_start || ctx->cur_line < 0 || ctx->cur_line >= ctx->ld->line_count) return;
    const LayoutLine *ln = &ctx->ld->lines[ctx->cur_line];
    const LayoutSpan *last = ln->last_span;
    if (last && last->hit_index >= 0 && last->hit_index != my_hit_idx &&
        last->col + last->width == ctx->cur_col) {
        if (next_w > 0 && ctx->cur_col + 1 + next_w > ctx->right_limit) {
            newline(ctx);
        } else if (ctx->cur_col + 1 < ctx->right_limit) {
            ctx->cur_col += 1;
        }
    }
}

static void layout_form_control(LayoutCtx *ctx, DomNode *node, PenStyle parent_pen) {
    if (node->style.visibility_hidden) return;
    PenStyle wp = pen_from_node(node, parent_pen, -1);

    if (node->tag == TAG_BUTTON) {
        char lbl[160];
        if (!get_button_label(node, lbl, sizeof(lbl))) return;
        TbBuf b;
        tb_buf_init(&b);
        tb_buf_printf(&b, "[ %s ]", lbl);

        int w = utf8_display_width(b.data, b.len);
        ensure_adjacent_hit_gap(ctx, -2, w);
        if (!ctx->at_line_start && ctx->cur_col + w > ctx->right_limit) newline(ctx);
        start_content_on_line(ctx);
        int hit = add_hit(ctx->ld, ctx->cur_line, ctx->cur_col, ctx->cur_col + w, HIT_BUTTON, node);
        wp.hit_index = hit;
        wp.bold      = 1;
        if (wp.fg.mode != CSS_COLOR_RGB) wp.fg = css_rgb(56, 189, 248);
        if (wp.bg.mode != CSS_COLOR_RGB) wp.bg = css_rgb(30, 41, 59);
        append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col, b.data, b.len, w, wp);
        ctx->cur_col += w;
        tb_buf_free(&b);
        return;
    }

    if (node->tag == TAG_SELECT) {
        char slbl[160];
        get_select_display_label(node, slbl, sizeof(slbl));
        TbBuf b;
        tb_buf_init(&b);
        tb_buf_printf(&b, "‹ %s ▾ ›", slbl);
        int w = utf8_display_width(b.data, b.len);
        ensure_adjacent_hit_gap(ctx, -2, w);
        if (!ctx->at_line_start && ctx->cur_col + w > ctx->right_limit) newline(ctx);
        start_content_on_line(ctx);
        wp.hit_index = add_hit(ctx->ld, ctx->cur_line, ctx->cur_col, ctx->cur_col + w, HIT_SELECT, node);
        wp.fg        = css_rgb(250, 204, 21);
        wp.bg        = css_rgb(30, 41, 59);
        append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col, b.data, b.len, w, wp);
        ctx->cur_col += w;
        tb_buf_free(&b);
        return;
    }

    /* <input> or <textarea> */
    const char *type = (node->tag == TAG_TEXTAREA) ? "textarea" : dom_get_attr(node, "type");
    if (!type || !*type) type = "text";

    if (tb_strcasecmp(type, "button") == 0 ||
        tb_strcasecmp(type, "submit") == 0 ||
        tb_strcasecmp(type, "reset") == 0) {
        char vbuf[160];
        const char *v = dom_get_attr(node, "value");
        normalize_inline_label(v ? v : "", vbuf, sizeof(vbuf));
        if (!vbuf[0]) snprintf(vbuf, sizeof(vbuf), "%s", (tb_strcasecmp(type, "submit") == 0) ? "Submit" : "Button");
        TbBuf b;
        tb_buf_init(&b);
        tb_buf_printf(&b, "[ %s ]", vbuf);
        int w = utf8_display_width(b.data, b.len);
        ensure_adjacent_hit_gap(ctx, -2, w);
        if (!ctx->at_line_start && ctx->cur_col + w > ctx->right_limit) newline(ctx);
        start_content_on_line(ctx);
        wp.hit_index = add_hit(ctx->ld, ctx->cur_line, ctx->cur_col, ctx->cur_col + w, HIT_BUTTON, node);
        wp.bold      = 1;
        wp.fg        = css_rgb(56, 189, 248);
        wp.bg        = css_rgb(30, 41, 59);
        append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col, b.data, b.len, w, wp);
        ctx->cur_col += w;
        tb_buf_free(&b);
        return;
    }

    if (tb_strcasecmp(type, "checkbox") == 0 || tb_strcasecmp(type, "radio") == 0) {
        bool chk = dom_input_get_checked(node);
        const char *box = (tb_strcasecmp(type, "radio") == 0)
                              ? (chk ? "(•)" : "( )")
                              : (chk ? "[✓]" : "[ ]");
        int w = 3;
        ensure_adjacent_hit_gap(ctx, -2, w);
        if (!ctx->at_line_start && ctx->cur_col + w > ctx->right_limit) newline(ctx);
        start_content_on_line(ctx);
        wp.hit_index = add_hit(ctx->ld, ctx->cur_line, ctx->cur_col, ctx->cur_col + w, HIT_CHECKBOX, node);
        wp.fg        = chk ? css_rgb(74, 222, 128) : css_rgb(148, 163, 184);
        wp.bold      = 1;
        append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col, box, strlen(box), w, wp);
        ctx->cur_col += w;
        return;
    }

    /* Text / Password / Search / Textarea input box */
    const char *val = dom_input_get_value(node);
    const char *ph  = dom_get_attr(node, "placeholder");
    bool is_pw      = (tb_strcasecmp(type, "password") == 0);
    bool is_editing = (ctx->editing_node == node);
    int box_w       = 26;
    const char *sz_attr = dom_get_attr(node, "size");
    if (sz_attr && atoi(sz_attr) > 4 && atoi(sz_attr) < 60) box_w = atoi(sz_attr) + 2;
    int max_avail   = ctx->right_limit - ctx->left_margin;
    if (!ctx->in_table_cell && max_avail > 10) max_avail -= 2;
    if (box_w > max_avail) box_w = max_avail;
    if (box_w < 4) box_w = 4;

    TbBuf b;
    tb_buf_init(&b);
    tb_buf_append_char(&b, '[');
    int inner_w = box_w - 2;
    int filled  = 0;

    if (val && *val) {
        size_t vlen = strlen(val);
        size_t start_off = 0;
        if ((int)vlen > inner_w - 1) start_off = vlen - (size_t)(inner_w - 1);
        for (size_t i = start_off; i < vlen && filled < inner_w; i++) {
            if (is_editing && i == ctx->edit_cursor && filled < inner_w) {
                tb_buf_append_cstr(&b, "▏");
                filled++;
            }
            if (filled < inner_w) {
                tb_buf_append_char(&b, is_pw ? '*' : (val[i] == '\n' ? ' ' : val[i]));
                filled++;
            }
        }
        if (is_editing && ctx->edit_cursor >= vlen && filled < inner_w) {
            tb_buf_append_cstr(&b, "▏");
            filled++;
        }
        wp.fg = is_editing ? css_rgb(254, 240, 138) : css_rgb(226, 232, 240);
    } else {
        if (is_editing) {
            tb_buf_append_cstr(&b, "▏");
            filled++;
            wp.fg = css_rgb(254, 240, 138);
        } else if (ph && *ph) {
            for (size_t i = 0; ph[i] && filled < inner_w; i++) {
                tb_buf_append_char(&b, ph[i]);
                filled++;
            }
            wp.fg = css_rgb(100, 116, 139);
        }
    }
    while (filled < inner_w) {
        tb_buf_append_char(&b, is_editing ? ' ' : '_');
        filled++;
    }
    tb_buf_append_char(&b, ']');

    ensure_adjacent_hit_gap(ctx, -2, box_w);
    if (!ctx->at_line_start && ctx->cur_col + box_w > ctx->right_limit) newline(ctx);
    start_content_on_line(ctx);
    wp.hit_index = add_hit(ctx->ld, ctx->cur_line, ctx->cur_col, ctx->cur_col + box_w, HIT_INPUT_TEXT, node);
    wp.bg        = is_editing ? css_rgb(30, 58, 138) : css_rgb(15, 23, 42);
    append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col, b.data, b.len, box_w, wp);
    ctx->cur_col += box_w;
    tb_buf_free(&b);
}

static bool subtree_has_rendered_visuals(const DomNode *n, bool is_root) {
    if (!n || n->type == DOM_NODE_COMMENT) return false;
    if (n->type == DOM_NODE_TEXT) {
        if (n->parent && n->parent->style.visibility_hidden) return false;
        for (const char *p = n->text; p && *p; p++) {
            if (!tb_isspace(*p)) return true;
        }
        return false;
    }
    if (n->type == DOM_NODE_ELEMENT) {
        if (!is_root && node_box_hidden(n)) return false;
        if (!n->style.visibility_hidden) {
            if (n->tag == TAG_BUTTON || n->tag == TAG_INPUT ||
                n->tag == TAG_SELECT || n->tag == TAG_TEXTAREA) return true;
            if (n->tag == TAG_IMG) {
                const char *alt = dom_get_attr(n, "alt");
                if (alt && *alt) return true;
            }
        }
        for (const DomNode *ch = n->first_child; ch; ch = ch->next_sibling) {
            if (subtree_has_rendered_visuals(ch, false)) return true;
        }
    }
    return false;
}

static bool try_emit_icon_only_interactive(LayoutCtx *ctx, DomNode *node, PenStyle my_pen) {
    if (!node || node->style.visibility_hidden || node_box_hidden(node)) return false;
    bool is_link  = (node->tag == TAG_A && dom_has_attr(node, "href"));
    bool is_label = (node->tag == TAG_LABEL && dom_has_attr(node, "for"));
    if (!is_link && !is_label) return false;
    if (is_label && node->owner_doc && node->owner_doc->root) {
        const char *for_id = dom_get_attr(node, "for");
        DomNode *target = (for_id && *for_id) ? dom_get_element_by_id(node->owner_doc->root, for_id) : NULL;
        if (!target || !node_box_hidden(target)) return false;
    }
    if (subtree_has_rendered_visuals(node, true)) return false;

    char lbl[160] = "";
    const char *aria = dom_get_attr(node, "aria-label");
    if (aria && *aria) normalize_inline_label(aria, lbl, sizeof(lbl));
    if (!lbl[0]) {
        char *raw = dom_get_text_content(node);
        if (raw) {
            normalize_inline_label(raw, lbl, sizeof(lbl));
            tb_free(raw);
        }
    }
    if (!lbl[0]) {
        const char *title = dom_get_attr(node, "title");
        if (title && *title) normalize_inline_label(title, lbl, sizeof(lbl));
    }
    if (!lbl[0] && is_label && node->owner_doc && node->owner_doc->root) {
        const char *for_id = dom_get_attr(node, "for");
        DomNode *target = (for_id && *for_id) ? dom_get_element_by_id(node->owner_doc->root, for_id) : NULL;
        if (target) {
            const char *t_aria = dom_get_attr(target, "aria-label");
            if (t_aria && *t_aria) normalize_inline_label(t_aria, lbl, sizeof(lbl));
        }
    }
    if (!lbl[0]) return false;

    TbBuf b;
    tb_buf_init(&b);
    tb_buf_printf(&b, "[ %s ]", lbl);
    my_pen.fg   = css_rgb(56, 189, 248);
    my_pen.bold = 1;
    emit_inline_text(ctx, b.data, b.len, my_pen, false);
    tb_buf_free(&b);
    return true;
}

static void layout_flex_item_inline(LayoutCtx *ctx, DomNode *node, PenStyle parent_pen) {
    if (!node) return;
    if (node->type == DOM_NODE_TEXT) {
        if (node->parent && node->parent->style.visibility_hidden) return;
        emit_inline_text(ctx, node->text, node->text ? strlen(node->text) : 0, parent_pen, false);
        return;
    }
    if (node->type != DOM_NODE_ELEMENT || !subtree_has_visible_element(node)) return;
    if (node->tag == TAG_BUTTON || node->tag == TAG_INPUT ||
        node->tag == TAG_SELECT || node->tag == TAG_TEXTAREA) {
        int sx = ctx->at_line_start ? ctx->left_margin : ctx->cur_col;
        int sy = ctx->cur_line;
        layout_form_control(ctx, node, parent_pen);
        node->box_x = (int16_t)sx;
        node->box_y = (int32_t)sy;
        node->box_w = (int16_t)(ctx->cur_col - sx > 0 ? ctx->cur_col - sx : 1);
        node->box_h = 1;
        return;
    }
    int hit_idx = parent_pen.hit_index;
    if (!node->style.visibility_hidden) {
        if (node->tag == TAG_A && dom_has_attr(node, "href")) {
            hit_idx = add_hit(ctx->ld, -1, 0, 0, HIT_LINK, node);
        } else if (node_has_click_handler(node)) {
            hit_idx = add_hit(ctx->ld, -1, 0, 0, HIT_CLICKABLE, node);
        }
    }
    PenStyle my_pen = pen_from_node(node, parent_pen, hit_idx);
    if (!node->style.visibility_hidden && node->style.bg_set && node->style.bg.mode == CSS_COLOR_RGB) {
        my_pen.bg = node->style.bg;
    }
    int pad_l = node->style.margin_left + node->style.padding_left;
    int pad_r = node->style.margin_right + node->style.padding_right;
    if (pad_l > 0) {
        start_content_on_line(ctx);
        ctx->cur_col += pad_l;
    }
    start_content_on_line(ctx);
    int item_start_col = ctx->cur_col;
    int item_start_line = ctx->cur_line;
    if (!try_emit_icon_only_interactive(ctx, node, my_pen)) {
        for (DomNode *ch = node->first_child; ch; ch = ch->next_sibling) {
            layout_flex_item_inline(ctx, ch, my_pen);
        }
    }
    if (node->style.width_cols > 0 && ctx->cur_col - item_start_col < node->style.width_cols) {
        ctx->cur_col = item_start_col + node->style.width_cols;
    }
    if (pad_r > 0) {
        ctx->cur_col += pad_r;
    }
    node->box_x = (int16_t)item_start_col;
    node->box_y = (int32_t)item_start_line;
    node->box_w = (int16_t)(ctx->cur_col - item_start_col > 0 ? ctx->cur_col - item_start_col : 1);
    node->box_h = (int32_t)(ctx->cur_line - item_start_line + 1);
}

static void shift_spans_in_range(LayoutDoc *ld, int line_idx, int col_min, int col_max, int shift) {
    if (shift <= 0 || line_idx < 0 || line_idx >= ld->line_count) return;
    LayoutLine *ln = &ld->lines[line_idx];
    int last_hit = -1;
    for (LayoutSpan *sp = ln->first_span; sp; sp = sp->next) {
        if (sp->col >= col_min && sp->col < col_max) {
            sp->col += shift;
            if (sp->hit_index >= 0 && sp->hit_index < ld->hit_count &&
                sp->hit_index != last_hit) {
                HitBox *hb = &ld->hits[sp->hit_index];
                if (hb->line_y == line_idx) {
                    hb->col_start += shift;
                    hb->col_end   += shift;
                    last_hit = sp->hit_index;
                }
            }
        }
    }
}

static void layout_node(LayoutCtx *ctx, DomNode *node, PenStyle parent_pen, int list_ord) {
    if (!node) return;

    if (node->type == DOM_NODE_TEXT) {
        if (node->parent && node->parent->style.visibility_hidden) return;
        bool pre = (node->parent && node->parent->style.pre);
        emit_inline_text(ctx, node->text, node->text ? strlen(node->text) : 0, parent_pen, pre);
        return;
    }
    if (node->type == DOM_NODE_COMMENT) return;
    if (node->type == DOM_NODE_DOCUMENT || node->type == DOM_NODE_FRAGMENT) {
        DomNode *start = (node->type == DOM_NODE_DOCUMENT && node->owner_doc && node->owner_doc->html)
                             ? node->owner_doc->html
                             : node->first_child;
        for (DomNode *ch = start; ch; ch = ch->next_sibling) {
            layout_node(ctx, ch, parent_pen, 0);
        }
        return;
    }

    /* Element Node */
    const CssStyle *st = &node->style;
    if (!subtree_has_visible_element(node)) {
        node->box_x = 0;
        node->box_y = 0;
        node->box_w = 0;
        node->box_h = 0;
        return;
    }

    if (node->tag == TAG_BR) {
        if (!st->visibility_hidden) {
            if (ctx->at_line_start) start_content_on_line(ctx);
            newline(ctx);
        }
        return;
    }
    if (node->tag == TAG_HR) {
        node->box_x = (int16_t)ctx->left_margin;
        node->box_y = (int32_t)ctx->cur_line;
        node->box_w = (int16_t)(ctx->right_limit - ctx->left_margin);
        node->box_h = 1;
        if (!st->visibility_hidden) {
            draw_horiz_border(ctx, ctx->left_margin, ctx->right_limit - 1, "─", "─",
                              css_rgb(71, 85, 105), (CssColor){0});
        }
        return;
    }
    if (node->tag == TAG_IMG) {
        if (st->visibility_hidden) return;
        const char *alt = dom_get_attr(node, "alt");
        if (alt && *alt) {
            TbBuf b;
            tb_buf_init(&b);
            tb_buf_printf(&b, "[🖼 %s]", alt);
            PenStyle ip = parent_pen;
            ip.fg = css_rgb(148, 163, 184);
            int sx = ctx->at_line_start ? ctx->left_margin : ctx->cur_col;
            int sy = ctx->cur_line;
            emit_inline_text(ctx, b.data, b.len, ip, false);
            node->box_x = (int16_t)sx;
            node->box_y = (int32_t)sy;
            node->box_w = (int16_t)utf8_display_width(b.data, b.len);
            node->box_h = 1;
            tb_buf_free(&b);
        }
        return;
    }
    if (node->tag == TAG_BUTTON || node->tag == TAG_INPUT ||
        node->tag == TAG_SELECT || node->tag == TAG_TEXTAREA) {
        int sx = ctx->at_line_start ? ctx->left_margin : ctx->cur_col;
        int sy = ctx->cur_line;
        layout_form_control(ctx, node, parent_pen);
        node->box_x = (int16_t)sx;
        node->box_y = (int32_t)sy;
        node->box_w = (int16_t)(ctx->cur_col - sx > 0 ? ctx->cur_col - sx : 1);
        node->box_h = 1;
        return;
    }
    if (st->display == CSS_DISP_TABLE || node->tag == TAG_TABLE) {
        int sy = ctx->cur_line;
        node->box_x = (int16_t)ctx->left_margin;
        layout_table(ctx, node, parent_pen);
        node->box_y = (int32_t)sy;
        node->box_w = (int16_t)(ctx->right_limit - ctx->left_margin);
        node->box_h = (int32_t)(ctx->cur_line - sy > 0 ? ctx->cur_line - sy : 1);
        return;
    }

    /* Determine interactivity hit box if link or clickable element */
    int hit_idx = parent_pen.hit_index;
    bool new_hit = false;
    if (!st->visibility_hidden) {
        if (node->tag == TAG_A && dom_has_attr(node, "href")) {
            hit_idx = add_hit(ctx->ld, -1, 0, 0, HIT_LINK, node);
            new_hit = true;
        } else if (node_has_click_handler(node)) {
            hit_idx = add_hit(ctx->ld, -1, 0, 0, HIT_CLICKABLE, node);
            new_hit = true;
        }
    }
    PenStyle my_pen = pen_from_node(node, parent_pen, hit_idx);

    if (st->display == CSS_DISP_INLINE || node->tag == TAG_SPAN) {
        int pad_l = st->margin_left + st->padding_left;
        int pad_r = st->margin_right + st->padding_right;
        if (pad_l > 0) {
            start_content_on_line(ctx);
            if (ctx->cur_col + pad_l < ctx->right_limit) ctx->cur_col += pad_l;
        } else if (new_hit) {
            ensure_adjacent_hit_gap(ctx, hit_idx, 0);
        }
        int sx = ctx->at_line_start ? ctx->left_margin : ctx->cur_col;
        int sy = ctx->cur_line;
        if (!try_emit_icon_only_interactive(ctx, node, my_pen)) {
            for (DomNode *ch = node->first_child; ch; ch = ch->next_sibling) {
                layout_node(ctx, ch, my_pen, 0);
            }
        }
        if (pad_r > 0 && !ctx->at_line_start && ctx->cur_col + pad_r < ctx->right_limit) {
            ctx->cur_col += pad_r;
        }
        node->box_x = (int16_t)sx;
        node->box_y = (int32_t)sy;
        node->box_w = (int16_t)(ctx->cur_line == sy && ctx->cur_col > sx ? ctx->cur_col - sx : (ctx->right_limit - sx));
        node->box_h = (int32_t)(ctx->cur_line - sy + 1);
        return;
    }

    /* Block, Flex, or List-Item Container */
    if (ctx->after_list_marker && node->tag != TAG_UL && node->tag != TAG_OL &&
        st->display != CSS_DISP_LIST_ITEM && !st->border) {
        ctx->after_list_marker   = false;
        ctx->pending_blank_lines = 0;
    } else {
        ctx->after_list_marker = false;
        newline(ctx);
        if (st->margin_top > ctx->pending_blank_lines) {
            ctx->pending_blank_lines = st->margin_top;
        }
    }

    int saved_left  = ctx->left_margin;
    int saved_right = ctx->right_limit;
    uint8_t saved_align = ctx->text_align;

    ctx->left_margin += st->margin_left;
    ctx->right_limit -= st->margin_right;
    if (st->width_cols > 0 && ctx->left_margin + st->width_cols < ctx->right_limit) {
        ctx->right_limit = ctx->left_margin + st->width_cols;
    } else if (st->width_cols < 0) {
        int pct = -st->width_cols;
        int w   = ((ctx->right_limit - ctx->left_margin) * pct) / 100;
        if (w >= 4) ctx->right_limit = ctx->left_margin + w;
    }
    if (ctx->right_limit - ctx->left_margin < 4) {
        ctx->right_limit = ctx->left_margin + 4;
    }

    int box_left  = ctx->left_margin;
    int box_right = ctx->right_limit - 1;
    int box_start_line = ctx->cur_line + ctx->pending_blank_lines;
    bool pushed_decor = false;

    bool use_box_bg = (!st->visibility_hidden && st->bg_set && st->bg.mode == CSS_COLOR_RGB &&
                       node->tag != TAG_HTML && node->tag != TAG_BODY &&
                       ((int)st->bg.r + (int)st->bg.g + (int)st->bg.b <= 600));

    if (!st->visibility_hidden && (st->border || node->tag == TAG_BLOCKQUOTE || use_box_bg)) {
        flush_pending_blanks(ctx);
        box_start_line = ctx->cur_line;
        if (st->border) {
            draw_horiz_border(ctx, box_left, box_right, "┌", "┐",
                              st->border_color, use_box_bg ? st->bg : (CssColor){0});
        }
        if (ctx->decor_depth < 16) {
            BoxDecor *d   = &ctx->decors[ctx->decor_depth++];
            d->border_fg  = st->border_color.mode == CSS_COLOR_RGB ? st->border_color : css_rgb(71, 85, 105);
            d->fill_bg    = use_box_bg ? st->bg : (CssColor){0};
            d->left_col   = box_left;
            d->right_col  = box_right;
            d->has_border = (st->border != 0);
            d->is_quote   = (node->tag == TAG_BLOCKQUOTE && !st->border);
            pushed_decor  = true;
        }
        if (st->border) {
            ctx->left_margin += 1;
            ctx->right_limit -= 1;
        } else if (node->tag == TAG_BLOCKQUOTE) {
            ctx->left_margin += 2;
        }
    }

    ctx->left_margin += st->padding_left;
    ctx->right_limit -= st->padding_right;
    if (ctx->right_limit - ctx->left_margin < 4) ctx->right_limit = ctx->left_margin + 4;
    ctx->cur_col    = ctx->left_margin;
    ctx->text_align = st->text_align;

    for (int pt = 0; pt < st->padding_top; pt++) {
        stamp_line_decors(ctx, ctx->cur_line);
        ctx->cur_line++;
        ctx->at_line_start = true;
    }
    if (pushed_decor || st->padding_top > 0) {
        ctx->pending_blank_lines = 0;
    }

    if (st->display == CSS_DISP_FLEX) {
        /* Horizontal row layout for flex items with gap & justify-content */
        start_content_on_line(ctx);
        int flex_line = ctx->cur_line;
        int flex_left = ctx->left_margin;
        int gap = st->gap > 0 ? st->gap : 1;

        DomNode *items[64];
        int item_c0[64], item_c1[64];
        int n_items = 0;

        for (DomNode *ch = node->first_child; ch && n_items < 64; ch = ch->next_sibling) {
            if (ch->type == DOM_NODE_COMMENT) continue;
            if (ch->type == DOM_NODE_ELEMENT && !subtree_has_visible_element(ch)) continue;
            if (ch->type == DOM_NODE_TEXT) {
                if (st->visibility_hidden) continue;
                const char *t = ch->text ? ch->text : "";
                while (*t && tb_isspace(*t)) t++;
                if (!*t) continue;
            }
            if (n_items > 0 && ctx->cur_line == flex_line) {
                ctx->cur_col += gap;
            }
            int c0 = ctx->cur_col;
            layout_flex_item_inline(ctx, ch, my_pen);
            int c1 = ctx->cur_col;
            items[n_items]   = ch;
            item_c0[n_items] = c0;
            item_c1[n_items] = c1;
            n_items++;
        }

        if (n_items > 0 && ctx->cur_line == flex_line) {
            int avail = ctx->right_limit - flex_left;
            int used  = ctx->cur_col - flex_left;
            int extra = avail - used;
            if (extra > 0) {
                if (st->justify_content == CSS_JUSTIFY_CENTER ||
                    st->justify_content == CSS_JUSTIFY_END) {
                    int sh = (st->justify_content == CSS_JUSTIFY_CENTER) ? (extra / 2) : extra;
                    shift_spans_in_range(ctx->ld, flex_line, flex_left, ctx->right_limit, sh);
                    for (int k = 0; k < n_items; k++) items[k]->box_x += (int16_t)sh;
                } else if (st->justify_content == CSS_JUSTIFY_SPACE_BETWEEN && n_items > 1) {
                    /* Shift from rightmost item to leftmost so ranges never collide */
                    for (int k = n_items - 1; k >= 1; k--) {
                        int sh = (extra * k) / (n_items - 1);
                        shift_spans_in_range(ctx->ld, flex_line, item_c0[k], item_c1[k], sh);
                        items[k]->box_x += (int16_t)sh;
                    }
                } else if (st->justify_content == CSS_JUSTIFY_SPACE_AROUND && n_items >= 1) {
                    for (int k = n_items - 1; k >= 0; k--) {
                        int sh = (extra * (2 * k + 1)) / (2 * n_items);
                        shift_spans_in_range(ctx->ld, flex_line, item_c0[k], item_c1[k], sh);
                        items[k]->box_x += (int16_t)sh;
                    }
                }
            }
        }
    } else {
        if (st->display == CSS_DISP_LIST_ITEM && !st->visibility_hidden) {
            start_content_on_line(ctx);
            PenStyle bp = parent_pen;
            bp.fg        = css_rgb(56, 189, 248);
            bp.bold      = 1;
            bp.hit_index = -1;
            char marker[24];
            if (list_ord > 0) snprintf(marker, sizeof(marker), "%d. ", list_ord);
            else snprintf(marker, sizeof(marker), " • ");
            int mw = utf8_display_width(marker, strlen(marker));
            append_span_raw(ctx->ld, ctx->cur_line, ctx->cur_col, marker, strlen(marker), mw, bp);
            ctx->cur_col           += mw;
            ctx->left_margin       += mw;
            ctx->after_list_marker  = true;
        }

        if (!try_emit_icon_only_interactive(ctx, node, my_pen)) {
            int child_ord = (node->tag == TAG_OL) ? 1 : 0;
            for (DomNode *ch = node->first_child; ch; ch = ch->next_sibling) {
                int pass_ord = 0;
                if (ch->type == DOM_NODE_ELEMENT && ch->style.display == CSS_DISP_LIST_ITEM &&
                    subtree_has_visible_element(ch)) {
                    pass_ord = (node->tag == TAG_OL) ? child_ord++ : 0;
                }
                layout_node(ctx, ch, my_pen, pass_ord);
            }
        }
    }

    newline(ctx);
    if (pushed_decor || st->padding_bottom > 0) {
        ctx->pending_blank_lines = 0;
    }
    for (int pb = 0; pb < st->padding_bottom; pb++) {
        stamp_line_decors(ctx, ctx->cur_line);
        ctx->cur_line++;
        ctx->at_line_start = true;
    }

    if (pushed_decor) {
        ctx->decor_depth--;
        if (st->border) {
            draw_horiz_border(ctx, box_left, box_right, "└", "┘",
                              st->border_color, use_box_bg ? st->bg : (CssColor){0});
        }
    }

    int box_end_line = ctx->cur_line;
    node->box_x = (int16_t)box_left;
    node->box_y = (int32_t)box_start_line;
    node->box_w = (int16_t)(box_right - box_left + 1);
    node->box_h = (int32_t)(box_end_line > box_start_line ? box_end_line - box_start_line : 1);

    ctx->left_margin = saved_left;
    ctx->right_limit = saved_right;
    ctx->cur_col     = saved_left;
    ctx->text_align  = saved_align;

    if (st->margin_bottom > ctx->pending_blank_lines) {
        ctx->pending_blank_lines = st->margin_bottom;
    }
}

void layout_build(LayoutDoc *ld, DomDocument *doc, int viewport_w,
                  DomNode *editing_node, size_t edit_cursor) {
    if (!ld) return;
    tb_arena_reset(&ld->arena);
    if (ld->lines && ld->line_cap > 0) {
        memset(ld->lines, 0, (size_t)ld->line_cap * sizeof(LayoutLine));
    }
    ld->line_count = 0;
    ld->hit_count  = 0;
    if (viewport_w < 20) viewport_w = 20;
    ld->viewport_w = viewport_w;

    if (!doc || !doc->root) return;
    if (doc->dirty_style) css_compute_document_ex(doc, NULL, viewport_w);

    LayoutCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ld            = ld;
    ctx.editing_node  = editing_node;
    ctx.edit_cursor   = edit_cursor;
    ctx.left_margin   = 0;
    ctx.right_limit   = viewport_w;
    ctx.cur_line      = 0;
    ctx.cur_col       = 0;
    ctx.at_line_start = true;

    PenStyle root_pen;
    memset(&root_pen, 0, sizeof(root_pen));
    root_pen.fg        = css_rgb(226, 232, 240);
    root_pen.hit_index = -1;

    if (doc->html) {
        doc->html->box_x = 0;
        doc->html->box_y = 0;
        doc->html->box_w = (int16_t)viewport_w;
    }
    layout_node(&ctx, doc->body ? doc->body : doc->root, root_pen, 0);
    newline(&ctx);
    if (doc->html) {
        doc->html->box_h = (int32_t)(ld->line_count > 0 ? ld->line_count : 1);
    }

    /* Materialize compact plain-text line cache for fast `/` search */
    TbBuf pb;
    tb_buf_init(&pb);
    for (int i = 0; i < ld->line_count; i++) {
        tb_buf_clear(&pb);
        int col = 0;
        for (const LayoutSpan *sp = ld->lines[i].first_span; sp; sp = sp->next) {
            while (col < sp->col) { tb_buf_append_char(&pb, ' '); col++; }
            tb_buf_append(&pb, sp->text, sp->byte_len);
            col += sp->width;
        }
        ld->lines[i].plain = tb_arena_strndup(&ld->arena, pb.data ? pb.data : "", pb.len);
    }
    tb_buf_free(&pb);
    doc->dirty_layout = false;
}

int layout_hit_test(const LayoutDoc *ld, int doc_y, int doc_x) {
    if (!ld || doc_y < 0 || doc_y >= ld->line_count) return -1;
    for (int i = 0; i < ld->hit_count; i++) {
        const HitBox *h = &ld->hits[i];
        if (h->line_y == doc_y && doc_x >= h->col_start && doc_x < h->col_end) {
            return i;
        }
    }
    return -1;
}

int layout_find_node_hit(const LayoutDoc *ld, const DomNode *node) {
    if (!ld || !node) return -1;
    for (int i = 0; i < ld->hit_count; i++) {
        if (ld->hits[i].node == node) return i;
    }
    return -1;
}

static void emit_ansi_sgr(TbBuf *out, const LayoutSpan *sp, CssColor line_bg, bool focused) {
    tb_buf_append_cstr(out, "\x1b[0");
    if (sp->bold || focused) tb_buf_append_cstr(out, ";1");
    if (sp->italic) tb_buf_append_cstr(out, ";3");
    if (sp->underline) tb_buf_append_cstr(out, ";4");
    if (sp->strike) tb_buf_append_cstr(out, ";9");
    if (focused) {
        tb_buf_append_cstr(out, ";38;2;15;23;42;48;2;56;189;248m");
        return;
    }
    if (sp->fg.mode == CSS_COLOR_RGB) {
        tb_buf_printf(out, ";38;2;%u;%u;%u", sp->fg.r, sp->fg.g, sp->fg.b);
    }
    CssColor bg = (sp->bg.mode == CSS_COLOR_RGB) ? sp->bg : line_bg;
    if (bg.mode == CSS_COLOR_RGB) {
        tb_buf_printf(out, ";48;2;%u;%u;%u", bg.r, bg.g, bg.b);
    }
    tb_buf_append_char(out, 'm');
}

void layout_render_line_ansi(const LayoutDoc *ld, int line_idx, int focused_hit,
                             int max_cols, bool use_color, const char *search_query,
                             TbBuf *out) {
    if (!ld || line_idx < 0 || line_idx >= ld->line_count) return;
    const LayoutLine *ln = &ld->lines[line_idx];
    bool has_search_hit = false;
    if (search_query && *search_query && ln->plain) {
        if (strcasestr(ln->plain, search_query) != NULL) has_search_hit = true;
    }

    int col = 0;
    for (const LayoutSpan *sp = ln->first_span; sp; sp = sp->next) {
        if (max_cols > 0 && sp->col >= max_cols) break;
        if (sp->col < col) continue; /* Overlap guard */

        while (col < sp->col && (max_cols <= 0 || col < max_cols)) {
            if (use_color && ln->fill_bg.mode == CSS_COLOR_RGB &&
                col >= ln->fill_start && col <= ln->fill_end) {
                tb_buf_printf(out, "\x1b[48;2;%u;%u;%um \x1b[0m",
                              ln->fill_bg.r, ln->fill_bg.g, ln->fill_bg.b);
            } else {
                tb_buf_append_char(out, ' ');
            }
            col++;
        }

        bool focused = (focused_hit >= 0 && sp->hit_index == focused_hit);
        CssColor eff_bg = (ln->fill_bg.mode == CSS_COLOR_RGB &&
                           col >= ln->fill_start && col <= ln->fill_end)
                              ? ln->fill_bg
                              : (CssColor){0};
        if (has_search_hit && !focused && eff_bg.mode != CSS_COLOR_RGB) {
            eff_bg = css_rgb(113, 63, 18);
        }

        if (use_color) emit_ansi_sgr(out, sp, eff_bg, focused);

        if (max_cols > 0 && col + sp->width > max_cols) {
            size_t i = 0;
            while (i < sp->byte_len && col < max_cols) {
                uint32_t cp = 0;
                size_t n = tb_utf8_decode(sp->text + i, sp->byte_len - i, &cp);
                int w = tb_unicode_width(cp);
                if (col + w > max_cols) break;
                tb_buf_append(out, sp->text + i, n);
                col += w;
                i   += n;
            }
        } else {
            tb_buf_append(out, sp->text, sp->byte_len);
            col += sp->width;
        }
        if (use_color) tb_buf_append_cstr(out, "\x1b[0m");
    }

    if (use_color && ln->fill_bg.mode == CSS_COLOR_RGB) {
        int end = ln->fill_end;
        if (max_cols > 0 && end >= max_cols) end = max_cols - 1;
        if (col <= end) {
            tb_buf_printf(out, "\x1b[48;2;%u;%u;%um", ln->fill_bg.r, ln->fill_bg.g, ln->fill_bg.b);
            while (col <= end) { tb_buf_append_char(out, ' '); col++; }
            tb_buf_append_cstr(out, "\x1b[0m");
        }
    }
}

void layout_render_document(const LayoutDoc *ld, bool use_color, TbBuf *out) {
    if (!ld || !out) return;
    for (int i = 0; i < ld->line_count; i++) {
        layout_render_line_ansi(ld, i, -1, ld->viewport_w, use_color, NULL, out);
        tb_buf_append_char(out, '\n');
    }
}
