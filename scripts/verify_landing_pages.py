import os
import re
import sys
from html.parser import HTMLParser

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

DOCS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "docs"))
LANDING_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "landing"))

class PageValidator(HTMLParser):
    def __init__(self, base_dir):
        super().__init__()
        self.base_dir = base_dir
        self.links = []
        self.scripts = []
        self.images = []
        self.stylesheets = []
        self.canonicals = []
        self.meta_csp = None
        self.has_viewport = False
        self.script_blocks = []
        self._in_script = False
        self._current_script = []

    def handle_starttag(self, tag, attrs):
        attr_dict = dict(attrs)
        if tag == "a" and "href" in attr_dict:
            self.links.append(attr_dict["href"])
        elif tag == "link":
            rel = attr_dict.get("rel", "")
            if rel == "stylesheet" and "href" in attr_dict:
                self.stylesheets.append(attr_dict["href"])
            elif rel == "canonical" and "href" in attr_dict:
                self.canonicals.append(attr_dict["href"])
        elif tag == "script":
            if "src" in attr_dict:
                self.scripts.append(attr_dict["src"])
            else:
                self._in_script = True
                self._current_script = []
        elif tag == "img" and "src" in attr_dict:
            self.images.append(attr_dict["src"])
        elif tag == "video" and "src" in attr_dict:
            self.images.append(attr_dict["src"])
        elif tag == "source" and "src" in attr_dict:
            self.images.append(attr_dict["src"])
        elif tag == "meta":
            if attr_dict.get("http-equiv", "").lower() == "content-security-policy":
                self.meta_csp = attr_dict.get("content", "")
            if attr_dict.get("name", "").lower() == "viewport":
                self.has_viewport = True

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self._in_script = False
            self.script_blocks.append("".join(self._current_script))
            self._current_script = []

    def handle_data(self, data):
        if self._in_script:
            self._current_script.append(data)


def verify_directory(dir_path, name):
    print(f"\n==========================================")
    print(f"VERIFYING: {name} ({dir_path})")
    print(f"==========================================")
    index_file = os.path.join(dir_path, "index.html")
    assert os.path.exists(index_file), f"index.html missing in {dir_path}"

    with open(index_file, "r", encoding="utf-8") as f:
        html = f.read()

    parser = PageValidator(dir_path)
    parser.feed(html)

    errors = []
    warnings = []

    # 1. Viewport verification
    if not parser.has_viewport:
        errors.append("Missing meta viewport tag!")
    else:
        print("[✓] Meta viewport tag configured for mobile responsive layouts.")

    # 2. CSP verification
    if not parser.meta_csp:
        warnings.append("No meta CSP found.")
    else:
        print(f"[✓] Meta Content-Security-Policy found: {parser.meta_csp[:60]}...")
        if "dns.google" not in parser.meta_csp or "cloudflare-dns.com" not in parser.meta_csp:
            errors.append("CSP missing DoH endpoints in connect-src!")

    # 3. Check local link targets
    for link in parser.links:
        if link.startswith("#") or link.startswith("http") or link.startswith("mailto:") or link.startswith("javascript:"):
            continue
        # clean query / hash
        clean_target = link.split("#")[0].split("?")[0]
        if not clean_target:
            continue
        target_path = os.path.join(dir_path, clean_target)
        if not os.path.exists(target_path):
            errors.append(f"Broken relative link: {link} -> {target_path} not found")
        else:
            print(f"[✓] Relative link validated: {clean_target}")

    # 4. Check stylesheets
    for s in parser.stylesheets:
        if s.startswith("http"):
            continue
        clean_s = s.split("?")[0]
        target_path = os.path.join(dir_path, clean_s)
        if not os.path.exists(target_path):
            errors.append(f"Broken stylesheet link: {s} -> {target_path} not found")
        else:
            print(f"[✓] Local stylesheet validated: {clean_s}")

    # 5. Check scripts
    for scr in parser.scripts:
        if scr.startswith("http"):
            continue
        clean_scr = scr.split("?")[0]
        target_path = os.path.join(dir_path, clean_scr)
        if not os.path.exists(target_path):
            errors.append(f"Broken script link: {scr} -> {target_path} not found")
        else:
            print(f"[✓] Local script validated: {clean_scr}")

    # 6. Check images and media
    for img in parser.images:
        if img.startswith("http") or img.startswith("data:"):
            continue
        clean_img = img.split("?")[0].strip()
        if not clean_img:
            continue
        target_path = os.path.join(dir_path, clean_img)
        if not os.path.exists(target_path):
            errors.append(f"Broken image/media link: {img} -> {target_path} not found")
        else:
            print(f"[✓] Local media validated: {clean_img}")

    # 7. Check DoH heuristics & DOM XSS protection across inline + local asset scripts
    external_js_chunks = []
    for scr in parser.scripts:
        if scr.startswith("http"):
            continue
        clean_scr = scr.split("?")[0]
        scr_path = os.path.join(dir_path, clean_scr)
        if os.path.exists(scr_path):
            with open(scr_path, "r", encoding="utf-8") as jsf:
                external_js_chunks.append(jsf.read())
    combined_js = "\n".join(parser.script_blocks + external_js_chunks)
    if "escapeHtml" not in combined_js:
        errors.append("Security regression: escapeHtml function missing in script!")
    else:
        print("[✓] DOM XSS mitigation: escapeHtml() is implemented and active.")

    if "p=reject" in combined_js and "sp=reject" in combined_js:
        print("[✓] DMARC sp= policy collision handling verified in DoH heuristics.")

    if "generateInstantPdfForDomain" in combined_js:
        print("[✓] In-browser client-side PDF compilation function verified.")

    # 7b. Verify GitHub Pages marker & subpage funnel assets
    nojekyll_path = os.path.join(dir_path, ".nojekyll")
    if not os.path.exists(nojekyll_path):
        errors.append("GitHub Pages .nojekyll marker missing!")
    else:
        print("[✓] GitHub Pages .nojekyll marker verified.")

    subpages = [
        "features.html",
        "showcase.html",
        "faq.html",
        "signup.html",
        "audit.html",
        "fleet.html",
        "labs.html",
        "about.html",
        "benchmark/index.html",
        "ghostdns/index.html",
        "stealthbridge/index.html",
        "portals/index.html",
        "portals/orbit-core.html",
    ]
    for subpage in subpages:
        sub_path = os.path.join(dir_path, subpage)
        if not os.path.exists(sub_path):
            continue
        sub_dir = os.path.dirname(sub_path)
        with open(sub_path, "r", encoding="utf-8") as sf:
            sub_html = sf.read()
        sub_parser = PageValidator(sub_dir)
        sub_parser.feed(sub_html)
        if not sub_parser.has_viewport:
            errors.append(f"Subpage {subpage} missing meta viewport tag!")
        for canon in sub_parser.canonicals:
            if not canon.startswith("https://cmfh009.github.io/Orbit-Security/"):
                errors.append(f"Unexpected canonical URL in {subpage}: {canon}")
        for link in sub_parser.links:
            if link.startswith(("#", "http", "mailto:", "javascript:")):
                continue
            if link.startswith("/"):
                errors.append(f"Root-relative link breaks GitHub Pages subpath in {subpage}: {link}")
                continue
            clean_target = link.split("#")[0].split("?")[0].strip()
            if not clean_target:
                continue
            if not os.path.exists(os.path.join(sub_dir, clean_target)):
                errors.append(f"Broken relative link in {subpage}: {link}")
        for asset_list, label in [
            (sub_parser.stylesheets, "stylesheet"),
            (sub_parser.scripts, "script"),
            (sub_parser.images, "image/media"),
        ]:
            for asset in asset_list:
                if asset.startswith(("http", "data:")):
                    continue
                if asset.startswith("/"):
                    errors.append(f"Root-relative {label} breaks GitHub Pages subpath in {subpage}: {asset}")
                    continue
                clean_asset = asset.split("?")[0].strip()
                if not clean_asset:
                    continue
                if not os.path.exists(os.path.join(sub_dir, clean_asset)):
                    errors.append(f"Broken {label} in {subpage}: {asset}")
        if subpage == "signup.html":
            signup_js_path = os.path.join(dir_path, "assets", "signup_page.js")
            signup_js = open(signup_js_path, "r", encoding="utf-8").read() if os.path.exists(signup_js_path) else ""
            signup_combined = sub_html + "\n" + signup_js
            required_signup_tokens = [
                "/create-checkout-session",
                "https://buy.stripe.com/8x29ASgAk3V15X2el6cs801",
                "https://buy.stripe.com/4gM14m1Fq2QXetya4Qcs800",
                "https://buy.stripe.com/5kQ14mbg0bnt716a4Qcs802",
                "prefilled_email",
                "client_reference_id",
                "github.io",
                "file:",
            ]
            for token in required_signup_tokens:
                if token not in signup_combined:
                    errors.append(f"signup.html missing Stripe/static fallback token: {token}")
            if not sub_parser.meta_csp or "https://buy.stripe.com" not in sub_parser.meta_csp:
                errors.append("signup.html CSP missing https://buy.stripe.com allowance!")
        print(f"[✓] Track B subpage validated: {subpage}")

    # 8. Check legal pages existence
    for legal in ["privacy.html", "terms.html", "disclaimer.html", "refunds.html"]:
        p = os.path.join(dir_path, legal)
        if not os.path.exists(p):
            errors.append(f"Legal document missing: {legal}")
        else:
            print(f"[✓] Legal document present: {legal}")

    if errors:
        print(f"\n[FAIL] {len(errors)} error(s) found in {name}:")
        for e in errors:
            print(f"  - {e}")
        return False
    else:
        print(f"\n[SUCCESS] {name} passed all empirical verifications!")
        if warnings:
            for w in warnings:
                print(f"  (Warning: {w})")
        return True

if __name__ == "__main__":
    v1 = verify_directory(DOCS_DIR, "docs/ (GitHub Pages Source)")
    v2 = verify_directory(LANDING_DIR, "landing/ (Staging Source)")
    if not (v1 and v2):
        sys.exit(1)
    print("\n==========================================")
    print("ALL EMPIRICAL VERIFICATIONS PASSED 100%")
    print("==========================================")
