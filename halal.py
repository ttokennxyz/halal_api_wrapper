"""
halalmm.com API client
----------------------
Refactored into a class-based client with Cloudflare clearance capabilities.

Usage:
    python3 halal.py list --status open
    python3 halal.py detail <deal_id>
    python3 halal.py create-deal <coin_id> <coin_network>
    python3 halal.py mint-invite
    python3 halal.py accept-invite <code>
    python3 halal.py solve
    python3 halal.py request GET /api/v1/deals
"""

import sys
import json
import hmac
import hashlib
import math
import time
import argparse
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

class HalalClient:
    def __init__(self, base_url="https://halalmm.com", secret=None, xor_keys=None, cookies=None):
        self.base_url = base_url.rstrip('/')
        
        # Default secret and XOR keys from original halal.py
        if isinstance(secret, str):
            secret = secret.encode()
        self.secret = secret or b"fb96ea6f16491573b767db73b9b7fc11b39bf250804c264ad4a2c37a42fdf466"
        
        self.xor_keys = xor_keys or {
            1: b"halalmm|resp_obf|user|v1",
            2: b"halalmm|resp_obf|admin|v1",
        }
        
        self.prefix = "/api/v1/_/"
        self.magic = bytes([219, 94])
        self.cookies = cookies or {}
        self.user_agent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:150.0) Gecko/20100101 Firefox/150.0"

    def _get_bucket(self, ts_ms: int) -> int:
        return math.floor(ts_ms / 1000 / 30)

    def _sorted_query(self, params: dict) -> str:
        if not params:
            return ""
        pairs = sorted(params.items(), key=lambda kv: (kv[0], str(kv[1])))
        return "&".join(f"{k}={v}" for k, v in pairs)

    def _generate_hmac(self, method: str, pathname: str, sorted_q: str, bucket: int) -> str:
        msg = f"{method.upper()}\n{pathname}\n{sorted_q}\n{bucket}".encode()
        return hmac.new(self.secret, msg, hashlib.sha256).digest()[:16].hex()

    def _build_url(self, method: str, pathname: str, params: dict | None = None) -> str:
        sorted_q = self._sorted_query(params or {})
        bucket = self._get_bucket(int(time.time() * 1000))
        h = self._generate_hmac(method, pathname, sorted_q, bucket)
        url = self.base_url + self.prefix + h
        if sorted_q:
            url += "?" + sorted_q
        return url

    def _xor(self, data: bytes, key: bytes) -> bytes:
        out = bytearray(len(data))
        kl = len(key)
        for i, b in enumerate(data):
            out[i] = b ^ key[i % kl]
        return bytes(out)

    def _decode_response(self, raw: bytes) -> object:
        if not raw:
            return {}
            
        # Binary XORed response
        if len(raw) >= 4 and raw[:2] == self.magic and raw[2] == 1:
            variant = raw[3]
            key = self.xor_keys.get(variant)
            if key is None:
                raise ValueError(f"Unknown variant byte: {variant}")
            payload = self._xor(raw[4:], key)
            try:
                return json.loads(payload.decode("utf-8", errors="replace").strip())
            except Exception as e:
                return {"error": f"Failed to parse XORed JSON: {e}", "payload_hex": payload[:100].hex()}
        
        # Regular JSON response
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            try:
                return {"raw_hex": raw[:200].hex()}
            except:
                return {"error": "Could not decode response"}

    def solve_cloudflare(self):
        """
        Integrated Playwright-based Cloudflare clearance solver (headless).
        Navigates to the base URL and waits for the challenge to resolve, 
        then extracts cookies.
        """
        if not sync_playwright:
            print("Error: sync_playwright not available. Install with 'pip install playwright'.", file=sys.stderr)
            return

        with sync_playwright() as p:
            print(f"[*] Solving Cloudflare challenge for {self.base_url} (headless)...", file=sys.stderr)
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(user_agent=self.user_agent)
            page = context.new_page()
            
            try:
                page.goto(self.base_url)
                # Cloudflare challenge typically takes a few seconds.
                # We wait for 10 seconds to be safe.
                page.wait_for_timeout(10000)
                
                # Extract cookies
                new_cookies = context.cookies()
                found_cf = False
                for c in new_cookies:
                    self.cookies[c['name']] = c['value']
                    if c['name'] == 'cf_clearance':
                        found_cf = True
                
                if found_cf:
                    print("[+] Successfully obtained cf_clearance cookie.", file=sys.stderr)
                else:
                    print("[-] Warning: cf_clearance cookie not found.", file=sys.stderr)
                    
            except Exception as e:
                print(f"[-] Playwright error: {e}", file=sys.stderr)
            finally:
                browser.close()

    def request(self, method: str, pathname: str,
                params: dict | None = None,
                body: dict | str | None = None,
                retry_on_auth=True) -> object:
        """
        Core request method handling URL generation, header injection, 
        cookie management, and automatic Cloudflare challenge solving.
        """
        url = self._build_url(method, pathname, params)
        
        cookie_str = "; ".join([f"{k}={v}" for k, v in self.cookies.items()])
        headers = {
            "User-Agent":      self.user_agent,
            "Accept":          "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "identity",
            "Referer":         self.base_url + "/",
            "Connection":      "keep-alive",
        }
        if cookie_str:
            headers["Cookie"] = cookie_str

        data = None
        if body is not None:
            if isinstance(body, dict):
                body = json.dumps(body)
            data = body.encode()
            headers["Content-Type"] = "application/json"

        req = Request(url, data=data, headers=headers, method=method.upper())
        try:
            with urlopen(req) as resp:
                return self._decode_response(resp.read())
        except HTTPError as e:
            # 403 Forbidden or 401 Unauthorized usually means cookies are missing or expired
            if e.code in (403, 401) and retry_on_auth:
                print(f"[*] Received HTTP {e.code}. Attempting Cloudflare clearance solver...", file=sys.stderr)
                self.solve_cloudflare()
                # Retry the request once after attempting to solve
                return self.request(method, pathname, params, body, retry_on_auth=False)
            
            raw = e.read()
            try:
                return self._decode_response(raw)
            except:
                return {"error": f"HTTP {e.code}", "message": e.reason}
        except Exception as e:
            return {"error": "Request failed", "message": str(e)}

    # --- High-Level Deal Methods ---

    def list_deals(self, status="open", limit=20, offset=0):
        """GET /api/v1/deals"""
        params = {"status": status, "limit": limit, "offset": offset}
        return self.request("GET", "/api/v1/deals", params=params)

    def get_deal(self, deal_id):
        """GET /api/v1/deals/{id}/detail"""
        return self.request("GET", f"/api/v1/deals/{deal_id}/detail")

    def create_deal(self, coin_id, coin_network):
        """POST /api/v1/deals"""
        return self.request("POST", "/api/v1/deals", body={"coin_id": coin_id, "coin_network": coin_network})

    def set_deal_role(self, deal_id, role):
        """POST /api/v1/deals/{id}/role"""
        return self.request("POST", f"/api/v1/deals/{deal_id}/role", body={"role": role})

    def confirm_deal_role(self, deal_id):
        """POST /api/v1/deals/{id}/role/confirm"""
        return self.request("POST", f"/api/v1/deals/{deal_id}/role/confirm")

    def set_deal_amount(self, deal_id, amount, currency):
        """POST /api/v1/deals/{id}/amount"""
        return self.request("POST", f"/api/v1/deals/{deal_id}/amount", body={"amount": amount, "currency": currency})

    def confirm_deal_amount(self, deal_id):
        """POST /api/v1/deals/{id}/amount/confirm"""
        return self.request("POST", f"/api/v1/deals/{deal_id}/amount/confirm")

    def release_deal(self, deal_id):
        """POST /api/v1/deals/{id}/release"""
        return self.request("POST", f"/api/v1/deals/{deal_id}/release")

    def cancel_deal(self, deal_id):
        """POST /api/v1/deals/{id}/cancel"""
        return self.request("POST", f"/api/v1/deals/{deal_id}/cancel")

    def get_dashboard(self):
        """GET /api/v1/dashboard-table"""
        return self.request("GET", "/api/v1/dashboard-table")

    # --- Invite Methods ---

    def mint_invite(self):
        """POST /api/v1/invites"""
        return self.request("POST", "/api/v1/invites")

    def accept_invite(self, code):
        """POST /api/v1/invites/accept"""
        return self.request("POST", "/api/v1/invites/accept", body={"code": code})

    # --- Specialized Routes ---

    def confirm_mutual_refund_cancel(self, deal_id):
        """POST /api/v1/deals/{id}/mutual-refund-cancel/confirm"""
        return self.request("POST", f"/api/v1/deals/{deal_id}/mutual-refund-cancel/confirm")

    def confirm_underpaid(self, deal_id, resolution=None):
        """POST /api/v1/deals/{id}/underpaid/confirm"""
        body = {}
        if resolution:
            body["resolution"] = resolution
        return self.request("POST", f"/api/v1/deals/{deal_id}/underpaid/confirm", body=body)

def main():
    ap = argparse.ArgumentParser(description="halalmm.com API client")
    ap.add_argument("--cookie", help="Manual cookie string (e.g. 'cf_clearance=...; halal_session=...')")
    ap.add_argument("--base-url", default="https://halalmm.com", help="Base URL")
    ap.add_argument("--decode", metavar="FILE", help="Decode a saved binary response file")
    
    subparsers = ap.add_subparsers(dest="command")

    # Generic request
    p_req = subparsers.add_parser("request", help="Raw API request")
    p_req.add_argument("method", help="HTTP method (GET, POST, etc.)")
    p_req.add_argument("path", help="API Path (e.g. /api/v1/deals)")
    p_req.add_argument("--params", nargs="*", help="Query parameters as K=V pairs")
    p_req.add_argument("--json", help="JSON body for the request")

    # Deal operations
    subparsers.add_parser("list", help="List deals").add_argument("--status", default="open")
    subparsers.add_parser("detail", help="Get deal detail").add_argument("id")
    
    p_create = subparsers.add_parser("create-deal", help="Create a new deal")
    p_create.add_argument("coin_id")
    p_create.add_argument("coin_network")

    subparsers.add_parser("release", help="Release a deal").add_argument("id")
    subparsers.add_parser("cancel", help="Cancel a deal").add_argument("id")
    subparsers.add_parser("dashboard", help="Get dashboard table")
    
    # Invites
    subparsers.add_parser("mint-invite", help="Mint a new invite")
    p_accept = subparsers.add_parser("accept-invite", help="Accept an invite")
    p_accept.add_argument("code")

    # Role & Amount
    p_role = subparsers.add_parser("set-role", help="Set deal role")
    p_role.add_argument("id")
    p_role.add_argument("role")
    subparsers.add_parser("confirm-role", help="Confirm deal role").add_argument("id")
    
    p_amt = subparsers.add_parser("set-amount", help="Set deal amount")
    p_amt.add_argument("id")
    p_amt.add_argument("amount")
    p_amt.add_argument("currency")
    subparsers.add_parser("confirm-amount", help="Confirm deal amount").add_argument("id")
    
    # Mutual Refund & Underpaid
    subparsers.add_parser("confirm-mutual", help="Confirm mutual refund cancel").add_argument("id")
    p_under = subparsers.add_parser("confirm-underpaid", help="Confirm underpaid deal")
    p_under.add_argument("id")
    p_under.add_argument("--resolution", help="Optional resolution string")

    # Cloudflare Solver
    subparsers.add_parser("solve", help="Force solve Cloudflare challenge and display cookies")

    args = ap.parse_args()

    # Handle binary decode
    if args.decode:
        client = HalalClient()
        try:
            with open(args.decode, "rb") as f:
                raw = f.read()
            print(json.dumps(client._decode_response(raw), indent=2, ensure_ascii=False))
        except Exception as e:
            print(f"Error decoding file: {e}")
        return

    # Parse cookies
    cookies = {}
    if args.cookie:
        for part in args.cookie.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k] = v
    
    client = HalalClient(base_url=args.base_url, cookies=cookies)

    if args.command == "solve":
        client.solve_cloudflare()
        print(json.dumps(client.cookies, indent=2))
        return

    result = None
    if args.command == "request":
        params = {}
        for kv in (args.params or []):
            k, _, v = kv.partition("=")
            params[k] = v
        body = json.loads(args.json) if args.json else None
        result = client.request(args.method, args.path, params, body)
    elif args.command == "list":
        result = client.list_deals(status=args.status)
    elif args.command == "detail":
        result = client.get_deal(args.id)
    elif args.command == "create-deal":
        result = client.create_deal(args.coin_id, args.coin_network)
    elif args.command == "release":
        result = client.release_deal(args.id)
    elif args.command == "cancel":
        result = client.cancel_deal(args.id)
    elif args.command == "dashboard":
        result = client.get_dashboard()
    elif args.command == "mint-invite":
        result = client.mint_invite()
    elif args.command == "accept-invite":
        result = client.accept_invite(args.code)
    elif args.command == "set-role":
        result = client.set_deal_role(args.id, args.role)
    elif args.command == "confirm-role":
        result = client.confirm_deal_role(args.id)
    elif args.command == "set-amount":
        result = client.set_deal_amount(args.id, args.amount, args.currency)
    elif args.command == "confirm-amount":
        result = client.confirm_deal_amount(args.id)
    elif args.command == "confirm-mutual":
        result = client.confirm_mutual_refund_cancel(args.id)
    elif args.command == "confirm-underpaid":
        result = client.confirm_underpaid(args.id, args.resolution)
    else:
        if not args.decode:
            ap.print_help()
        return

    if result is not None:
        print(json.dumps(result, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()