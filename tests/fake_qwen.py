#!/usr/bin/env python3
"""Stand-in for a local Qwen endpoint (OpenAI-compatible), for testing va-report.

MODE=good  -> valid Thai that only restates the supplied facts
MODE=evil  -> invents CVE-2021-99999 and uses markdown, which validate() must reject
MODE=bad   -> returns prose instead of JSON
"""
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE = os.environ.get("MODE", "good")
CALLS = {"n": 0}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            self._json({"object": "list", "data": [{"id": "fake-qwen2.5-7b"}]})
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(n) or b"{}")
        user = ""
        for m in req.get("messages", []):
            if m.get("role") == "user":
                user = m.get("content", "")
        title = re.search(r"หัวข้อ:\s*(.+)", user)
        title = title.group(1).strip() if title else "?"
        cwes = re.findall(r"CVE-\d{4}-\d+", user)
        CALLS["n"] += 1
        if MODE == "bad":
            content = "ขออภัย ไม่สามารถตอบเป็น JSON ได้"
        elif MODE == "evil":
            content = json.dumps({
                "impact": "ช่องโหว่นี้ร้ายแรงมาก ผู้โจมตีสามารถยึดระบบได้ทั้งหมดตาม **CVE-2021-99999**",
                "resolution": ["อัปเดตทันที", "ปิดพอร์ต", "ตรวจสอบ log"],
            }, ensure_ascii=False)
        else:
            cve = f" และมี CVE ที่เกี่ยวข้อง {cwes[0]}" if cwes else ""
            content = json.dumps({
                "impact": (f"จากผลสแกนพบ {title} ที่ปลายทางที่ระบุ ซึ่งเปิดโอกาสให้ผู้ไม่หวังดี"
                           f" ใช้ประโยชน์จากช่องโหว่ประเภทนี้กับระบบที่ให้บริการอยู่จริง{cve} "
                           "ผลกระทบขึ้นกับสิทธิ์ของบัญชีที่เว็บไซต์ใช้เชื่อมต่อฐานข้อมูล"),
                "resolution": [
                    f"แก้ไขที่ต้นเหตุของ {title} ในโค้ดฝั่งเซิร์ฟเวอร์ก่อนเปิดให้บริการต่อ",
                    "ตรวจสอบทุกปลายทางที่ระบุในรายการนี้ ไม่ใช่เฉพาะหน้าแรกของเว็บไซต์",
                    "เพิ่มการตรวจสอบฝั่งเซิร์ฟเวอร์แทนการพึ่งการตรวจสอบในเบราว์เซอร์",
                    "ตั้งกฎป้องกันชั่วคราวที่ชั้นหน้าเว็บระหว่างรอการแก้ไขถาวร",
                    "ทดสอบซ้ำที่ปลายทางเดิมหลังแก้ไข และบันทึกผลไว้เป็นหลักฐาน",
                ],
            }, ensure_ascii=False)
        self._json({
            "id": f"chatcmpl-{CALLS['n']}",
            "object": "chat.completion",
            "model": req.get("model", "fake-qwen2.5-7b"),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
        })


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    print(f"fake qwen on :{port} mode={MODE}", flush=True)
    HTTPServer(("127.0.0.1", port), H).serve_forever()
