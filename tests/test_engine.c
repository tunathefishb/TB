#include "test_harness.h"
#include "browser.h"
#include "css.h"
#include "dom.h"
#include "js.h"
#include "layout.h"
#include "mem.h"
#include "net.h"

/* ── Test 4: HTML5 Parser, Entities, CSS Specificity Cascade, & Selectors ── */
void test_dom_and_css(void) {
    printf("[4/14] Testing HTML5 parser, entities, CSS specificity cascade, & selectors...\n");
    const char *html =
        "<!DOCTYPE html><html><head><title>  DOM &amp; CSS &mdash; Test  </title>"
        "<style>"
        "  p { color: #112233; }"
        "  .highlight { color: #445566; font-weight: bold; }"
        "  #hero { color: #ff0088; }"
        "  .ghost { display: none; }"
        "</style></head><body>"
        "<div class='card'><p id='hero' class='highlight'>Alpha &copy; &#65;</p>"
        "<ul><li data-role='js-item' class='active'>One<li>Two</ul>"
        "<span class='ghost' style='display:block; color: rgb(10, 20, 30)'>Override</span>"
        "</div></body></html>";

    DomDocument *doc = dom_parse_html(html, strlen(html));
    ASSERT_TRUE(doc != NULL, "dom_parse_html succeeds");
    char *title = dom_get_title(doc);
    ASSERT_STR_EQ(title, "DOM & CSS \xe2\x80\x94 Test", "Entity decode + whitespace collapse in <title>");
    tb_free(title);

    css_compute_document(doc, NULL);
    DomNode *hero = dom_get_element_by_id(doc->root, "hero");
    ASSERT_TRUE(hero != NULL, "getElementById('hero')");
    ASSERT_TRUE(hero->style.fg.r == 0xff && hero->style.fg.g == 0x00 && hero->style.fg.b == 0x88,
                "#id specificity beats .class and tag");
    ASSERT_TRUE(hero->style.bold == 1, ".highlight font-weight cascades alongside #hero color");

    DomNode *ov = dom_query_selector(doc->root, "div.card span.ghost");
    ASSERT_TRUE(ov != NULL && ov->style.display == CSS_DISP_BLOCK && ov->style.fg.g == 20,
                "Inline style overrides stylesheet display:none and rgb()");

    DomNode *li = dom_query_selector(doc->root, "div.card > ul li.active[data-role^='js']:first-child");
    ASSERT_TRUE(li != NULL, "Complex combinator + attribute + :first-child selector");
    dom_doc_free(doc);

    /* Phase 1 & Phase 3: CSS Custom Properties (--* / var()), !important, @media,
     * + / ~ / :not() / :nth-child() / :empty / :root selectors, #rgba & hsl() colors,
     * display:flex row layout with gap & justify-content, getComputedStyle,
     * getBoundingClientRect, CustomEvent, history.pushState, and modern DOM convenience APIs */
    const char *modern_html =
        "<!DOCTYPE html><html><head><style>"
        "  :root { --brand: #102030; --accent: hsl(120, 100%, 50%); }"
        "  .box { color: var(--brand); width: 20px; }"
        "  .first { color: #998877 !important; }"
        "  .override-try { color: #111111; }"
        "  .first + .second { color: var(--accent); }"
        "  .first ~ .third:not(.skip):nth-child(3) { font-weight: bold; }"
        "  .empty-el:empty { display: none; }"
        "  @media (min-width: 40px) { .row { display: flex; gap: 16px; justify-content: space-between; } }"
        "  @media print { .row { display: none !important; } }"
        "</style></head><body>"
        "<div id='flex-row' class='row'>"
        "  <div id='item1' class='box first'>One</div>"
        "  <div id='item2' class='box second'>Two</div>"
        "  <div id='item3' class='box third'>Three</div>"
        "</div>"
        "<div id='empty1' class='empty-el'></div>"
        "<div id='dom-play'><span id='anchor'>Mid</span></div>"
        "</body></html>";

    DomDocument *mdoc = dom_parse_html(modern_html, strlen(modern_html));
    ASSERT_TRUE(mdoc != NULL, "Parse modern CSS & flex HTML");

    LayoutDoc ldoc;
    layout_init(&ldoc);
    layout_build(&ldoc, mdoc, 80, NULL, 0);

    DomNode *item1 = dom_get_element_by_id(mdoc->root, "item1");
    DomNode *item2 = dom_get_element_by_id(mdoc->root, "item2");
    DomNode *item3 = dom_get_element_by_id(mdoc->root, "item3");
    DomNode *empty1 = dom_get_element_by_id(mdoc->root, "empty1");

    ASSERT_TRUE(item1 && item1->style.fg.r == 0x99 && item1->style.fg.g == 0x88 && item1->style.fg.b == 0x77,
                "!important color overrides var(--brand)");
    ASSERT_TRUE(item2 && item2->style.fg.r == 0x00 && item2->style.fg.g == 0xff && item2->style.fg.b == 0x00,
                "Adjacent sibling (.first + .second) + var(--accent) + hsl(120,100%,50%) resolved to pure green");
    ASSERT_TRUE(item3 && item3->style.bold == 1,
                "General sibling (.first ~ .third:not(.skip):nth-child(3)) matched");
    ASSERT_TRUE(empty1 && empty1->style.display == CSS_DISP_NONE,
                ":empty pseudo-class hid empty element");
    ASSERT_TRUE(item1 && item2 && item3 && item1->box_y == item2->box_y && item2->box_y == item3->box_y &&
                item2->box_x > item1->box_x && item3->box_x > item2->box_x,
                "display:flex positioned child items horizontally on the same row with space-between");

    JsVm *vm = js_vm_new();
    vm->viewport_w = 80;
    vm->viewport_h = 24;
    js_bind_document(vm, mdoc, "https://example.com:8080/app/index.html?tab=1#top");

    const char *dom_api_js =
        "const play = document.getElementById('dom-play');\n"
        "const anchor = document.getElementById('anchor');\n"
        "const pre = document.createElement('b'); pre.textContent = 'Pre';\n"
        "const post = document.createElement('i'); post.textContent = 'Post';\n"
        "anchor.before(pre);\n"
        "anchor.after(post);\n"
        "play.insertAdjacentHTML('beforeend', '<u id=\"adj\">Adj</u>');\n"
        "const frag = document.createDocumentFragment();\n"
        "const f1 = document.createElement('em'); f1.textContent = 'Frag';\n"
        "frag.append(f1);\n"
        "play.append(frag);\n"
        "const cs = getComputedStyle(document.getElementById('flex-row'));\n"
        "const rect = document.getElementById('item2').getBoundingClientRect();\n"
        "let evDetail = '';\n"
        "play.addEventListener('custom-ping', e => { evDetail = e.detail.msg; });\n"
        "anchor.dispatchEvent(new CustomEvent('custom-ping', { bubbles: true, detail: { msg: 'pong!' } }));\n"
        "history.pushState({ page: 2 }, '', '/app/next?tab=2#sec');\n"
        "document.cookie = 'sid=xyz987; Path=/';\n"
        "JSON.stringify({\n"
        "  text: play.textContent,\n"
        "  containsAdj: play.contains(document.getElementById('adj')),\n"
        "  display: cs.display,\n"
        "  justify: cs.justifyContent,\n"
        "  item2LeftPos: rect.left > 0,\n"
        "  evDetail,\n"
        "  locPath: location.pathname,\n"
        "  locSearch: location.search,\n"
        "  locHash: location.hash,\n"
        "  histLen: history.length,\n"
        "  cookie: document.cookie\n"
        "});";

    JsVal dres = js_undefined();
    bool dok = js_eval(vm, dom_api_js, strlen(dom_api_js), &dres);
    ASSERT_TRUE(dok && dres.type == JS_OBJECT && dres.u.obj->obj_type == OBJ_STRING,
                "DOM convenience APIs, getComputedStyle, getBoundingClientRect, CustomEvent, history/location & cookie script succeeds");
    if (dok && dres.type == JS_OBJECT && dres.u.obj->obj_type == OBJ_STRING) {
        const char *got = ((JsStr *)dres.u.obj)->data;
        const char *exp =
            "{\"text\":\"PreMidPostAdjFrag\",\"containsAdj\":true,"
            "\"display\":\"flex\",\"justify\":\"space-between\",\"item2LeftPos\":true,"
            "\"evDetail\":\"pong!\",\"locPath\":\"/app/next\",\"locSearch\":\"?tab=2\","
            "\"locHash\":\"#sec\",\"histLen\":2,\"cookie\":\"sid=xyz987\"}";
        ASSERT_STR_EQ(got, exp, "Exact DOM convenience, geometry, event, history/location & cookie verification");
    }

    const char *edge_dom_js =
        "const styleEl = document.createElement('style');\n"
        "styleEl.textContent = '#var-test { display: none; display: var(--undef-var); color: #123456; }';\n"
        "document.head.appendChild(styleEl);\n"
        "const vt = document.createElement('div'); vt.id = 'var-test';\n"
        "document.body.appendChild(vt);\n"
        "const dispBefore = getComputedStyle(vt).display;\n"
        "vt.style.display = 'block';\n"
        "const dispInline = getComputedStyle(vt).display;\n"
        "vt.style.display = '';\n"
        "const dispAfterClear = getComputedStyle(vt).display;\n"
        "vt.style.setProperty('--undef-var', 'flex');\n"
        "const dispWithCustom = getComputedStyle(vt).display;\n"
        "vt.style.removeProperty('--undef-var');\n"
        "const dispAfterRemove = getComputedStyle(vt).display;\n"
        "const tree = document.createElement('div');\n"
        "tree.innerHTML = '<div class=\"outer\"><div class=\"mid\"><div class=\"mid\"><span id=\"bt-leaf\" class=\"leaf\">L</span></div></div></div>'\n"
        "               + '<div class=\"sbox\"><b class=\"sa\"></b><i class=\"sb\"></i><i class=\"sb\"><u id=\"bt-sib\">S</u></i></div>';\n"
        "document.body.appendChild(tree);\n"
        "const m1 = tree.querySelector('.outer > .mid .leaf');\n"
        "const m2 = tree.querySelector('.sa ~ .sb + .sb > #bt-sib');\n"
        "const victim = document.createElement('span'); victim.id = 'victim';\n"
        "victim.innerHTML = '<b id=\"victim-child\">old</b>';\n"
        "tree.appendChild(victim);\n"
        "const victimChild = document.getElementById('victim-child');\n"
        "victim.outerHTML = '<strong id=\"survivor\">new</strong>';\n"
        "const byId = document.getElementById.bind(document);\n"
        "const surv = byId('survivor');\n"
        "let timerResolved = false;\n"
        "new Promise(resolve => setTimeout(resolve, 0)).then(() => { timerResolved = true; });\n";
    JsVal eres = js_undefined();
    bool eok = js_eval(vm, edge_dom_js, strlen(edge_dom_js), &eres);
    js_run_timers(vm);
    js_gc_collect(vm);
    const char *edge_dom_verify =
        "JSON.stringify({\n"
        "  dispBefore,\n"
        "  dispInline,\n"
        "  dispAfterClear,\n"
        "  dispWithCustom,\n"
        "  dispAfterRemove,\n"
        "  btLeaf: m1 ? m1.id : null,\n"
        "  btSib: m2 ? m2.id : null,\n"
        "  victimTag: victimChild.parentNode ? victimChild.parentNode.tagName : null,\n"
        "  victimParent: victimChild.parentNode ? victimChild.parentNode.parentNode : 'detached',\n"
        "  survText: surv ? surv.textContent : null,\n"
        "  timerResolved\n"
        "});";
    eok = eok && js_eval(vm, edge_dom_verify, strlen(edge_dom_verify), &eres);
    ASSERT_TRUE(eok && eres.type == JS_OBJECT && eres.u.obj->obj_type == OBJ_STRING,
                "DOM/CSS edge-case regression script succeeds");
    if (eok && eres.type == JS_OBJECT && eres.u.obj->obj_type == OBJ_STRING) {
        const char *got = ((JsStr *)eres.u.obj)->data;
        const char *exp =
            "{\"dispBefore\":\"none\",\"dispInline\":\"block\",\"dispAfterClear\":\"none\","
            "\"dispWithCustom\":\"flex\",\"dispAfterRemove\":\"none\",\"btLeaf\":\"bt-leaf\",\"btSib\":\"bt-sib\","
            "\"victimTag\":\"SPAN\",\"victimParent\":null,\"survText\":\"new\",\"timerResolved\":true}";
        ASSERT_STR_EQ(got, exp, "CSS var(--undef) & dynamic custom prop set/remove, selector backtracking, outerHTML descendant wrapper safety, bound native DOM method, and setTimeout(resolve)");
    }

    tb_cookies_clear();
    js_vm_free(vm);
    layout_free(&ldoc);
    dom_doc_free(mdoc);

    /* Part A Regression: innerText vs textContent, <center>, align="right",
     * recursive <table> cell layout with interactive form controls & inline <script>,
     * adjacent link spacing, .lsbb span button wrappers, and legacy Google homepage JS DOM bindings */
    const char *google_html =
        "<!DOCTYPE html><html><head><style>"
        "body { background: #fff; color: #1f1f1f; }"
        ".hidden-note { display: none; }"
        ".ds { display: inline-block; }"
        ".lsbb { background: #f8f9fa; border: 1px solid #dadce0; display: block; }"
        "</style></head>"
        "<body bgcolor='#fff' onload='document.f.q.focus()'>"
        "<div id='gbar'><a href='/imghp'>Images</a><a href='/maps'>Maps</a></div>"
        "<div id='guser' align='right'><a href='/login'>Sign in</a></div>"
        "<center>"
        "  <img id='hplogo' name='logo' src='/logo.png' alt='Google'>"
        "  <form action='index.html' name='f'>"
        "    <table><tr>"
        "      <td>&nbsp;</td>"
        "      <td align='center'>"
        "        <input name='ie' value='ISO-8859-1' type='hidden'>"
        "        <input id='q-in' name='q' size='25' value=''>"
        "        <br>"
        "        <span class='ds'><span class='lsbb'><input name='btnG' type='submit' value='Google Search'></span></span>"
        "        <span class='ds'><span class='lsbb'><input name='btnI' type='submit' value=\"I'm Feeling Lucky\" "
        "               onclick=\"if(this.form.q.value)this.form.iflsig.disabled=false;else{top.location='about:blank';return false;}\"></span></span>"
        "        <input name='iflsig' value='AL9hbdg' disabled type='hidden'>"
        "      </td>"
        "      <td>"
        "        <a href='/advanced_search'>Advanced search</a>"
        "        <script>(function(){ window._tdScriptRan = true; })();</script>"
        "        <style>.unused { color: red; }</style>"
        "        <span class='hidden-note'>SecretHidden</span>"
        "      </td>"
        "    </tr></table>"
        "  </form>"
        "</center></body></html>";

    DomDocument *gdoc = dom_parse_html(google_html, strlen(google_html));
    ASSERT_TRUE(gdoc != NULL, "Parse Google-style <center><form><table> HTML");
    LayoutDoc gldoc;
    layout_init(&gldoc);
    layout_build(&gldoc, gdoc, 140, NULL, 0);

    char *body_tc = dom_get_text_content(gdoc->body);
    char *body_it = dom_get_inner_text(gdoc->body);
    ASSERT_TRUE(body_tc && strstr(body_tc, "_tdScriptRan") != NULL && strstr(body_tc, "SecretHidden") != NULL,
                "dom_get_text_content includes raw <script>, <style>, and display:none text");
    ASSERT_TRUE(body_it && strstr(body_it, "_tdScriptRan") == NULL &&
                strstr(body_it, ".unused") == NULL && strstr(body_it, "SecretHidden") == NULL &&
                strstr(body_it, "Advanced search") != NULL,
                "dom_get_inner_text excludes <script>, <style>, and display:none nodes");
    tb_free(body_tc);
    tb_free(body_it);

    TbBuf gdump;
    tb_buf_init(&gdump);
    layout_render_document(&gldoc, false, &gdump);
    ASSERT_TRUE(gdump.data && strstr(gdump.data, "_tdScriptRan") == NULL,
                "Table cell layout does not leak inline <script> source into rendered TUI output");
    ASSERT_TRUE(gdump.data && strstr(gdump.data, "[ Google Search ] [ I'm Feeling Lucky ]") != NULL,
                "Interactive submit buttons inside .lsbb spans render side-by-side on the same row");
    ASSERT_TRUE(gdump.data && strstr(gdump.data, "Images Maps") != NULL,
                "Adjacent <a> links without whitespace are separated by a visual column gap");
    tb_buf_free(&gdump);

    DomNode *q_node   = dom_get_element_by_id(gdoc->root, "q-in");
    DomNode *sign_in  = dom_query_selector(gdoc->root, "#guser a");
    int q_hit         = layout_find_node_hit(&gldoc, q_node);
    int sign_hit      = layout_find_node_hit(&gldoc, sign_in);
    ASSERT_TRUE(q_hit >= 0 && gldoc.hits[q_hit].col_start > 35,
                "<input name='q'> inside <center><table> has a HitBox centered horizontally");
    ASSERT_TRUE(sign_hit >= 0 && gldoc.hits[sign_hit].col_start > 100,
                "<div align='right'> right-aligns child link and its HitBox");

    JsVm *gvm = js_vm_new();
    gvm->viewport_w = 100;
    gvm->viewport_h = 28;
    js_bind_document(gvm, gdoc, "https://www.google.com/");
    const char *legacy_js =
        "document.f.q.focus();\n"
        "const img = new Image(1, 1);\n"
        "img.src = '/gen_204?atyp=i';\n"
        "JSON.stringify({\n"
        "  hasTop: window.top === window && window.parent === window,\n"
        "  formsLen: document.forms.length,\n"
        "  imagesLen: document.images.length,\n"
        "  namedForm: document.f.tagName,\n"
        "  namedInput: document.f.q.id,\n"
        "  ctrlFormMatch: document.f.q.form === document.f,\n"
        "  elementsLen: document.f.elements.length,\n"
        "  activeId: document.activeElement ? document.activeElement.id : null,\n"
        "  imgTag: img.tagName,\n"
        "  imgSrc: img.src,\n"
        "  innerClean: document.body.innerText.indexOf('_tdScriptRan') === -1\n"
        "});";
    JsVal gres = js_undefined();
    bool gok = js_eval(gvm, legacy_js, strlen(legacy_js), &gres);
    ASSERT_TRUE(gok && gres.type == JS_OBJECT && gres.u.obj->obj_type == OBJ_STRING,
                "Legacy Google JS DOM bindings script succeeds");
    if (gok && gres.type == JS_OBJECT && gres.u.obj->obj_type == OBJ_STRING) {
        const char *got = ((JsStr *)gres.u.obj)->data;
        const char *exp =
            "{\"hasTop\":true,\"formsLen\":1,\"imagesLen\":1,\"namedForm\":\"FORM\","
            "\"namedInput\":\"q-in\",\"ctrlFormMatch\":true,\"elementsLen\":5,"
            "\"activeId\":\"q-in\",\"imgTag\":\"IMG\",\"imgSrc\":\"/gen_204?atyp=i\",\"innerClean\":true}";
        ASSERT_STR_EQ(got, exp, "Legacy DOM Level 0 bindings (document.f.q, form.elements, activeElement, new Image)");
    }

    js_vm_free(gvm);
    layout_free(&gldoc);
    dom_doc_free(gdoc);

    /* Modern HTML5/CSS/DOM Engine Verification:
     * - <dialog> hidden when closed, visible with [open], showModal()/close()
     * - visibility:hidden (with visibility:visible child override)
     * - max-height:0; overflow:hidden collapsed containers
     * - opacity:0; position:absolute hidden checkbox vs visible opacity:0 <select>
     * - sr-only 1px clipped text hiding
     * - Multi-line <button> single-line label normalization
     * - <select> selected <option> display text + select.options / selectedIndex
     * - <li><div>...</div></li> inline bullet alignment
     * - Global DOM constructors (Node, Element, HTMLElement, HTMLDialogElement) & 'oninput' in document */
    const char *mod2_html =
        "<!DOCTYPE html><html><head><style>"
        "  .vis-hide { visibility: hidden; }"
        "  .vis-show { visibility: visible; }"
        "  .collapsed { max-height: 0; overflow: hidden; }"
        "  .chk-overlay { opacity: 0; position: absolute; }"
        "  .sel-overlay { opacity: 0; position: absolute; }"
        "  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(1px, 1px, 1px, 1px); }"
        "</style></head><body>"
        "<dialog id='dlg-closed'>SecretModalText</dialog>"
        "<dialog id='dlg-open' open>VisibleOpenDialog</dialog>"
        "<div class='vis-hide'>GhostParent<span class='vis-show'>VisibleChild</span></div>"
        "<div class='collapsed'>CollapsedAccordionBody</div>"
        "<input type='checkbox' id='ov-chk' class='chk-overlay'>"
        "<select id='lang-sel' class='sel-overlay'>"
        "  <option value='en'>English</option>"
        "  <option value='fr' selected>Fran\xc3\xa7""ais</option>"
        "  <option value='de'>Deutsch</option>"
        "</select>"
        "<span class='sr-only'>ScreenReaderOnlyLabel</span>"
        "<button id='search-btn'>\n  <span class='sr-only'>Icon</span>\n  Search\n</button>"
        "<ul><li><div>BulletItemOne</div></li></ul>"
        "</body></html>";

    DomDocument *m2doc = dom_parse_html(mod2_html, strlen(mod2_html));
    ASSERT_TRUE(m2doc != NULL, "Parse modern visibility, <dialog>, <select>, & <button> HTML");
    LayoutDoc m2ldoc;
    layout_init(&m2ldoc);
    layout_build(&m2ldoc, m2doc, 92, NULL, 0);

    TbBuf m2dump;
    tb_buf_init(&m2dump);
    layout_render_document(&m2ldoc, false, &m2dump);
    ASSERT_TRUE(m2dump.data != NULL, "Render modern HTML5 visibility layout");
    if (m2dump.data) {
        ASSERT_TRUE(strstr(m2dump.data, "SecretModalText") == NULL,
                    "Closed <dialog> is hidden by UA stylesheet");
        ASSERT_TRUE(strstr(m2dump.data, "VisibleOpenDialog") != NULL,
                    "<dialog open> renders visibly");
        ASSERT_TRUE(strstr(m2dump.data, "GhostParent") == NULL &&
                    strstr(m2dump.data, "VisibleChild") != NULL,
                    "visibility:hidden hides parent text while visibility:visible child still renders");
        ASSERT_TRUE(strstr(m2dump.data, "CollapsedAccordionBody") == NULL,
                    "max-height:0 + overflow:hidden collapses container from layout");
        ASSERT_TRUE(strstr(m2dump.data, "[ ]") == NULL && strstr(m2dump.data, "[x]") == NULL,
                    "opacity:0 + position:absolute hides CSS toggle checkbox");
        ASSERT_TRUE(strstr(m2dump.data, "Fran\xc3\xa7""ais") != NULL,
                    "opacity:0 <select> remains visible and displays selected <option> label");
        ASSERT_TRUE(strstr(m2dump.data, "ScreenReaderOnlyLabel") == NULL,
                    "1px clipped sr-only element is hidden");
        ASSERT_TRUE(strstr(m2dump.data, "[ Search ]") != NULL,
                    "Multi-line <button> with sr-only icon normalizes to single-line [ Search ]");
        ASSERT_TRUE(strstr(m2dump.data, "\xe2\x80\xa2 BulletItemOne") != NULL,
                    "<li><div>BulletItemOne</div></li> renders inline with bullet marker");
    }
    tb_buf_free(&m2dump);

    JsVm *m2vm = js_vm_new();
    js_bind_document(m2vm, m2doc, "https://example.org/");
    const char *m2_js =
        "const dlg = document.getElementById('dlg-closed');\n"
        "const wasOpen = dlg.open;\n"
        "dlg.showModal();\n"
        "const afterShow = dlg.open && dlg.hasAttribute('open');\n"
        "dlg.close();\n"
        "const afterClose = !dlg.open && !dlg.hasAttribute('open');\n"
        "const sel = document.getElementById('lang-sel');\n"
        "const initIdx = sel.selectedIndex;\n"
        "const optLen = sel.options.length;\n"
        "sel.selectedIndex = 2;\n"
        "const afterIdx = sel.value + ':' + sel.options[2].selected;\n"
        "let undefThrew = false;\n"
        "try { void someCompletelyUndeclaredIdentifierXYZ; } catch (e) { undefThrew = String(e).indexOf('ReferenceError') === 0; }\n"
        "JSON.stringify({\n"
        "  wasOpen, afterShow, afterClose,\n"
        "  initIdx, optLen, afterIdx,\n"
        "  isElem: sel instanceof Element && sel instanceof HTMLElement && sel instanceof Node,\n"
        "  isDlg: dlg instanceof HTMLDialogElement && dlg instanceof Element,\n"
        "  nodeConst: Node.ELEMENT_NODE === 1 && Node.TEXT_NODE === 3,\n"
        "  hasMatches: typeof Element.prototype.matches === 'function',\n"
        "  hasOninput: ('oninput' in document) && ('onclick' in sel),\n"
        "  noGhostGlobal: !('someCompletelyUndeclaredIdentifierXYZ' in window),\n"
        "  undefThrew\n"
        "});";
    JsVal m2res = js_undefined();
    bool m2ok = js_eval(m2vm, m2_js, strlen(m2_js), &m2res);
    ASSERT_TRUE(m2ok && m2res.type == JS_OBJECT && m2res.u.obj->obj_type == OBJ_STRING,
                "HTMLDialogElement, HTMLSelectElement, Element/Node globals, & IDL 'in' check evaluate cleanly");
    if (m2ok && m2res.type == JS_OBJECT && m2res.u.obj->obj_type == OBJ_STRING) {
        const char *got = ((JsStr *)m2res.u.obj)->data;
        const char *exp =
            "{\"wasOpen\":false,\"afterShow\":true,\"afterClose\":true,"
            "\"initIdx\":1,\"optLen\":3,\"afterIdx\":\"de:true\","
            "\"isElem\":true,\"isDlg\":true,\"nodeConst\":true,"
            "\"hasMatches\":true,\"hasOninput\":true,\"noGhostGlobal\":true,\"undefThrew\":true}";
        ASSERT_STR_EQ(got, exp, "Exact HTMLDialogElement, select.options/selectedIndex, instanceof Element/Node, & 'oninput' in document");
    }

    js_vm_free(m2vm);
    layout_free(&m2ldoc);
    dom_doc_free(m2doc);

    TbMemStats mst;
    tb_mem_stats(&mst);
    ASSERT_TRUE(mst.heap_live == 0,
                "Zero leaked bytes on custom slab allocator after DOM/JS teardown (including detached outerHTML subtrees)");
}

/* ── Test 7: Full Browser Controller, Interactive Widgets, History, & Demos ── */
void test_browser_lifecycle(void) {
    printf("[7/14] Testing browser navigation, widget events, input editing, & history...\n");
    TbBrowser b;
    tb_browser_init(&b, 92, 28, false);

    /* 1. about:home interactive buttons */
    ASSERT_TRUE(tb_browser_navigate(&b, "about:home", true), "Navigate to about:home");
    bool ok = tb_browser_eval_repl(&b,
        "document.getElementById('btn-inc').click();"
        "document.getElementById('btn-inc').click();"
        "document.getElementById('btn-fib').click();");
    ASSERT_TRUE(ok, "Click #btn-inc x2 and #btn-fib on about:home");
    DomNode *cnt = dom_get_element_by_id(b.doc->root, "cnt");
    char *cnt_txt = dom_get_text_content(cnt);
    ASSERT_STR_EQ(cnt_txt, "2", "#cnt updated to 2");
    tb_free(cnt_txt);

    /* 2. about:demo reactive Todo input editing + expression calculator */
    ASSERT_TRUE(tb_browser_navigate(&b, "about:demo", true), "Navigate to about:demo");
    DomNode *todo_in = dom_get_element_by_id(b.doc->root, "todo-in");
    int in_hit = layout_find_node_hit(&b.layout, todo_in);
    ASSERT_TRUE(in_hit >= 0, "Locate #todo-in HitBox in layout");
    dom_input_set_value(todo_in, "Zero leak");
    tb_browser_activate_hit(&b, in_hit);
    tb_browser_edit_key(&b, '!', 0);
    tb_browser_stop_editing(&b);
    ASSERT_STR_EQ(dom_input_get_value(todo_in), "Zero leak!", "Live cursor typing updated <input>");

    DomNode *todo_add = dom_get_element_by_id(b.doc->root, "todo-add");
    int add_hit = layout_find_node_hit(&b.layout, todo_add);
    ASSERT_TRUE(add_hit >= 0, "Locate #todo-add HitBox");
    tb_browser_activate_hit(&b, add_hit);

    TbBuf dump;
    tb_buf_init(&dump);
    layout_render_document(&b.layout, false, &dump);
    ASSERT_TRUE(dump.data && strstr(dump.data, "Zero leak!") != NULL,
                "Newly added Todo item appears in rendered TUI layout");
    tb_buf_free(&dump);

    /* 2b. Toggle Todo item button (whose click handler sets ul.innerHTML='' and frees the clicked button mid-dispatch!) */
    ASSERT_TRUE(tb_browser_eval_repl(&b,
        "window._todoBubbled = 0; "
        "document.getElementById('todo-list').addEventListener('click', function(){ window._todoBubbled++; });"),
        "Attach bubbling click listener on #todo-list");
    DomNode *todo_btn0 = dom_query_selector(b.doc->root, "#todo-list button");
    int btn0_hit = layout_find_node_hit(&b.layout, todo_btn0);
    ASSERT_TRUE(btn0_hit >= 0, "Locate first #todo-list button HitBox");
    tb_browser_activate_hit(&b, btn0_hit);

    DomNode *todo_stats = dom_get_element_by_id(b.doc->root, "todo-stats");
    char *stats_txt = dom_get_text_content(todo_stats);
    ASSERT_STR_EQ(stats_txt, "3 remaining of 4 tasks",
                  "Toggling first Todo button via HitBox updated #todo-stats without UAF/segfault");
    tb_free(stats_txt);

    JsVal bub_v = js_undefined();
    ASSERT_TRUE(js_eval(b.vm, "window._todoBubbled", 19, &bub_v) &&
                bub_v.type == JS_NUMBER && (int)bub_v.u.num == 1,
                "Click event still bubbles to parent #todo-list after target <button> is destroyed by innerHTML=''");

    /* Toggle again and click #todo-clear */
    DomNode *todo_btn1 = dom_query_selector(b.doc->root, "#todo-list button");
    int btn1_hit = layout_find_node_hit(&b.layout, todo_btn1);
    ASSERT_TRUE(btn1_hit >= 0, "Locate re-rendered #todo-list button HitBox");
    tb_browser_activate_hit(&b, btn1_hit);

    DomNode *todo_clear = dom_get_element_by_id(b.doc->root, "todo-clear");
    int clear_hit = layout_find_node_hit(&b.layout, todo_clear);
    ASSERT_TRUE(clear_hit >= 0, "Locate #todo-clear HitBox");
    tb_browser_activate_hit(&b, clear_hit);

    todo_stats = dom_get_element_by_id(b.doc->root, "todo-stats");
    stats_txt = dom_get_text_content(todo_stats);
    ASSERT_STR_EQ(stats_txt, "2 remaining of 2 tasks",
                  "Clicking #todo-clear removed completed Todo items cleanly");
    tb_free(stats_txt);

    /* 3. about:memory churn button & demos/index.html external script + history back */
    ASSERT_TRUE(tb_browser_navigate(&b, "about:memory", true), "Navigate to about:memory");
    ASSERT_TRUE(tb_browser_eval_repl(&b, "document.getElementById('btn-churn').click()"),
                "Run 5,000-object churn button in about:memory");

    ASSERT_TRUE(tb_browser_navigate(&b, "demos/index.html", true), "Navigate to demos/index.html");
    JsVal ext_ok = js_undefined();
    ASSERT_TRUE(js_eval(b.vm, "Boolean(window.TBExternalWidgetLoaded)", 38, &ext_ok) &&
                ext_ok.type == JS_BOOL && ext_ok.u.boolean,
                "External <script src='widget.js'> executed on demos/index.html");

    ASSERT_TRUE(tb_browser_back(&b) && strcmp(b.current_url, "about:memory") == 0,
                "History Back restored about:memory");
    ASSERT_TRUE(tb_browser_forward(&b) && strstr(b.current_url, "demos/index.html") != NULL,
                "History Forward restored demos/index.html");

    /* 4. Part A: Table-nested form submission with named submit buttons (btnG vs btnI) & top.location */
    ASSERT_TRUE(tb_browser_eval_repl(&b,
        "document.body.innerHTML = `"
        "<center><form action='index.html' name='f'><table><tr><td>"
        "<input id='q' name='q' value=''>"
        "<input id='btnG' name='btnG' type='submit' value='Google Search'>"
        "<input id='btnI' name='btnI' type='submit' value=\"I'm Feeling Lucky\" "
        " onclick=\"if(this.form.q.value)this.form.iflsig.disabled=false;else{top.location='about:help';return false;}\">"
        "<input name='iflsig' value='AL9hbdg' disabled type='hidden'>"
        "</td></tr></table></form></center>`;"
        "document.f.q.focus();"),
        "Inject Google-style table form and focus document.f.q");
    DomNode *q_el = dom_get_element_by_id(b.doc->root, "q");
    ASSERT_TRUE(b.focused_hit >= 0 && b.layout.hits[b.focused_hit].node == q_el,
                "document.f.q.focus() synced browser focused_hit to <input name='q'>");

    /* Click btnI with empty query -> should navigate to about:help via top.location and return false */
    DomNode *btnI_el = dom_get_element_by_id(b.doc->root, "btnI");
    int btnI_hit = layout_find_node_hit(&b.layout, btnI_el);
    ASSERT_TRUE(btnI_hit >= 0, "Locate #btnI inside table cell");
    tb_browser_activate_hit(&b, btnI_hit);
    ASSERT_STR_EQ(b.current_url, "about:help",
                  "Empty-query Lucky button navigated via top.location='about:help' without submitting form");

    /* Go back to demos/index.html, re-inject form, set query='linux', click btnG */
    ASSERT_TRUE(tb_browser_back(&b), "Back to demos/index.html");
    ASSERT_TRUE(tb_browser_eval_repl(&b,
        "document.body.innerHTML = `"
        "<center><form action='index.html' name='f'><table><tr><td>"
        "<input id='q' name='q' value='linux'>"
        "<input id='btnG' name='btnG' type='submit' value='Google Search'>"
        "<input id='btnI' name='btnI' type='submit' value=\"I'm Feeling Lucky\" "
        " onclick=\"if(this.form.q.value)this.form.iflsig.disabled=false;else{top.location='about:help';return false;}\">"
        "<input name='iflsig' value='AL9hbdg' disabled type='hidden'>"
        "</td></tr></table></form></center>`;"),
        "Re-inject form with q='linux'");
    DomNode *btnG_el = dom_get_element_by_id(b.doc->root, "btnG");
    int btnG_hit = layout_find_node_hit(&b.layout, btnG_el);
    ASSERT_TRUE(btnG_hit >= 0, "Locate #btnG inside table cell");
    tb_browser_activate_hit(&b, btnG_hit);
    ASSERT_TRUE(strstr(b.current_url, "index.html?q=linux&btnG=Google+Search") != NULL,
                "Clicking btnG serialized q=linux&btnG=Google+Search and omitted btnI and disabled iflsig");

    /* Now test clicking btnI with non-empty query -> onclick enables iflsig and submits btnI */
    ASSERT_TRUE(tb_browser_eval_repl(&b,
        "document.body.innerHTML = `"
        "<center><form action='index.html' name='f'><table><tr><td>"
        "<input id='q' name='q' value='c11'>"
        "<input id='btnG' name='btnG' type='submit' value='Google Search'>"
        "<input id='btnI' name='btnI' type='submit' value=\"I'm Feeling Lucky\" "
        " onclick=\"if(this.form.q.value)this.form.iflsig.disabled=false;else{top.location='about:help';return false;}\">"
        "<input name='iflsig' value='AL9hbdg' disabled type='hidden'>"
        "</td></tr></table></form></center>`;"),
        "Re-inject form with q='c11'");
    btnI_el = dom_get_element_by_id(b.doc->root, "btnI");
    btnI_hit = layout_find_node_hit(&b.layout, btnI_el);
    ASSERT_TRUE(btnI_hit >= 0, "Locate #btnI for non-empty query");
    tb_browser_activate_hit(&b, btnI_hit);
    ASSERT_TRUE(strstr(b.current_url, "index.html?q=c11&btnI=I%27m+Feeling+Lucky&iflsig=AL9hbdg") != NULL,
                "Clicking btnI with q='c11' enabled hidden iflsig in onclick and serialized btnI + iflsig");

    /* 5. Modern Interactive Controls:
     *    - <label for='chk'> toggling CSS-hidden checkbox + :checked sibling menu
     *    - tb_browser_select_set_option() updating <select> & firing change
     *    - Live <input> editing syncing document.activeElement + keydown/input/keyup + ArrowDown + el.click()
     *    - Same-document #fragment jump (with percent-decoding) & Back restoring scroll_y without reload */
    ASSERT_TRUE(tb_browser_navigate(&b, "about:blank", true), "Navigate to about:blank for interactive test");
    ASSERT_TRUE(tb_browser_eval_repl(&b,
        "window._navCanary = 42;"
        "window._selChanges = '';"
        "window._keyLog = [];"
        "document.body.innerHTML = `"
        "<style>"
        "  #nav-chk { opacity: 0; position: absolute; }"
        "  #nav-menu { display: none; }"
        "  #nav-chk:checked ~ #nav-menu { display: block; }"
        "</style>"
        "<input type='checkbox' id='nav-chk'>"
        "<label id='nav-lbl' for='nav-chk'>Toggle Menu</label>"
        "<div id='nav-menu'>ExpandedDrawerItem</div>"
        "<select id='pick-lang'>"
        "  <option value='en'>English</option>"
        "  <option value='ja'>Japanese</option>"
        "  <option value='es'>Spanish</option>"
        "</select>"
        "<input id='typeahead' value=''>"
        "<div id='suggest'><a id='sug-link' href='#Sec_%22Target%22'>JumpToTarget</a></div>"
        "<div style='margin-top: 600px;'>Spacer</div>"
        "<p>` + 'Line<br>'.repeat(60) + `</p>"
        "<h2 id='Sec_\"Target\"'>Reached Target Heading</h2>`;"
        "document.getElementById('pick-lang').addEventListener('change', function(e){"
        "  window._selChanges = this.value;"
        "});"
        "const ta = document.getElementById('typeahead');"
        "ta.addEventListener('keydown', function(e){"
        "  window._keyLog.push('kd:' + e.key + ':' + e.keyCode + ':' + (document.activeElement === ta));"
        "  if (e.keyCode === 40) { e.preventDefault(); document.getElementById('sug-link').click(); }"
        "});"
        "ta.addEventListener('input', function(){"
        "  window._keyLog.push('in:' + ta.value + ':' + (document.activeElement === ta));"
        "});"),
        "Set up <label for>, <select>, typeahead <input>, and tall #fragment target");

    tb_browser_relayout_if_needed(&b, true);
    TbBuf pbuf;
    tb_buf_init(&pbuf);
    layout_render_document(&b.layout, false, &pbuf);
    ASSERT_TRUE(pbuf.data && strstr(pbuf.data, "ExpandedDrawerItem") == NULL,
                "Drawer hidden before clicking <label for='nav-chk'>");
    tb_buf_free(&pbuf);

    DomNode *nav_lbl = dom_get_element_by_id(b.doc->root, "nav-lbl");
    int lbl_hit = layout_find_node_hit(&b.layout, nav_lbl);
    ASSERT_TRUE(lbl_hit >= 0, "<label for='nav-chk'> receives a clickable HitBox");
    tb_browser_activate_hit(&b, lbl_hit);
    tb_buf_init(&pbuf);
    layout_render_document(&b.layout, false, &pbuf);
    ASSERT_TRUE(pbuf.data && strstr(pbuf.data, "ExpandedDrawerItem") != NULL,
                "Activating <label for='nav-chk'> toggled hidden checkbox and revealed :checked ~ #nav-menu");
    tb_buf_free(&pbuf);

    DomNode *pick_sel = dom_get_element_by_id(b.doc->root, "pick-lang");
    DomNode *es_opt   = dom_query_selector(pick_sel, "option[value='es']");
    tb_browser_select_set_option(&b, pick_sel, es_opt);
    JsVal sel_ev = js_undefined();
    ASSERT_TRUE(js_eval(b.vm, "window._selChanges", 18, &sel_ev) &&
                sel_ev.type == JS_OBJECT && sel_ev.u.obj->obj_type == OBJ_STRING &&
                strcmp(((JsStr *)sel_ev.u.obj)->data, "es") == 0,
                "tb_browser_select_set_option selected option and fired 'change' event");

    /* Activate #typeahead input, type 'C', then press ArrowDown -> triggers sug-link.click() -> jumps to #Sec_"Target"! */
    DomNode *ta_node = dom_get_element_by_id(b.doc->root, "typeahead");
    int ta_hit = layout_find_node_hit(&b.layout, ta_node);
    ASSERT_TRUE(ta_hit >= 0 && b.scroll_y == 0, "Locate #typeahead at top of page (scroll_y == 0)");
    tb_browser_activate_hit(&b, ta_hit);
    tb_browser_edit_key(&b, 'C', TB_EDIT_NONE);
    tb_browser_edit_key(&b, 0, TB_EDIT_DOWN);

    ASSERT_TRUE(b.scroll_y > 30,
                "ArrowDown in typeahead triggered sug-link.click() -> same-doc jump to percent-decoded <h2 id='Sec_\"Target\"'>");
    JsVal canary_v = js_undefined();
    ASSERT_TRUE(js_eval(b.vm, "window._navCanary + '|' + window._keyLog.join(',')", 50, &canary_v) &&
                canary_v.type == JS_OBJECT && canary_v.u.obj->obj_type == OBJ_STRING,
                "Same-document #fragment jump preserved live JS VM state without reloading");
    if (canary_v.type == JS_OBJECT && canary_v.u.obj->obj_type == OBJ_STRING) {
        ASSERT_STR_EQ(((JsStr *)canary_v.u.obj)->data,
                      "42|kd:C:67:true,in:C:true,kd:ArrowDown:40:true",
                      "Exact activeElement===input, keyCode 67 & 40, and preserved JS state across #fragment jump");
    }

    ASSERT_TRUE(tb_browser_back(&b) && b.scroll_y == 0,
                "History Back after same-document #fragment jump restored scroll_y == 0 in-place");

    tb_browser_free(&b);
}

/* ── Test 15: >20,000-Node Giant DOM + Elastic Heap Growth & Shrink-Back ── */
void test_elastic_large_dom(void) {
    printf("[15/15] Testing >22,000-node giant HTML5 DOM & elastic heap expand/shrink...\n");

    /* Set a tight 2 MB soft cap with elastic growth up to 64 MB */
    size_t soft_cap = 2U * 1024U * 1024U;
    tb_mem_set_limit(soft_cap);
    tb_mem_set_elastic(true, TB_ELASTIC_HEAP_MAX);

    TbBuf big_html;
    tb_buf_init(&big_html);
    tb_buf_append_cstr(&big_html, "<!DOCTYPE html><html><body><h1>Encyclopedia Scale Test</h1><ul>");
    for (int i = 0; i < 7500; i++) {
        tb_buf_printf(&big_html, "<li><a href='#s%d'>Sec %d</a> <span>Text</span></li>", i, i);
    }
    tb_buf_append_cstr(&big_html, "</ul><p id='tail-marker'>COMPLETE_GIANT_RENDER_OK</p></body></html>");

    DomDocument *doc = dom_parse_html(big_html.data, big_html.len);
    tb_buf_free(&big_html);
    ASSERT_TRUE(doc != NULL && doc->node_count > 22000,
                "Parsed >22,000 DOM nodes without hitting old 16,384 node cap");

    LayoutDoc ldoc;
    layout_init(&ldoc);
    layout_build(&ldoc, doc, 92, NULL, 0);

    TbMemStats mid_ms;
    tb_mem_stats(&mid_ms);
    ASSERT_TRUE(mid_ms.heap_limit > soft_cap,
                "Elastic allocator automatically expanded heap ceiling above 2 MB soft cap for giant page");

    DomNode *tail = doc ? dom_get_element_by_id(doc->root, "tail-marker") : NULL;
    ASSERT_TRUE(tail != NULL && tail->box_y > 7000,
                "Final element (#tail-marker) after 22,000+ nodes was laid out completely without truncation");

    layout_free(&ldoc);
    dom_doc_free(doc);
    tb_mem_trim();

    TbMemStats end_ms;
    tb_mem_stats(&end_ms);
    ASSERT_TRUE(end_ms.heap_live == 0,
                "Zero leaked bytes after freeing >22,000-node DOM & layout");
    ASSERT_TRUE(end_ms.heap_limit == soft_cap,
                "tb_mem_trim() shrank elastic heap limit back down to initial 2 MB soft cap");

    tb_mem_set_elastic(false, TB_ELASTIC_HEAP_MAX);
    tb_mem_set_limit(TB_DEFAULT_HEAP_LIMIT);
}
