import os
import json
import hmac
import base64
import hashlib
import requests

from fastapi import FastAPI, Request, Header, HTTPException
from fastapi.responses import JSONResponse
from dotenv import load_dotenv

load_dotenv()

app = FastAPI()

APPS_SCRIPT_URL = os.getenv("APPS_SCRIPT_URL", "")
APPS_SCRIPT_SECRET = os.getenv("APPS_SCRIPT_SECRET", "")

LINE_CHANNEL_SECRET = os.getenv("LINE_CHANNEL_SECRET", "")
LINE_CHANNEL_ACCESS_TOKEN = os.getenv("LINE_CHANNEL_ACCESS_TOKEN", "")

LINE_REPLY_API = "https://api.line.me/v2/bot/message/reply"


@app.get("/")
async def health_check():
    return {"status": "ok"}


@app.get("/debug/apps-script")
def debug_apps_script():
    if not APPS_SCRIPT_URL:
        return {"status": "error", "message": "APPS_SCRIPT_URL not set"}

    try:
        r = requests.get(APPS_SCRIPT_URL, timeout=20)
        return {
            "status": "ok",
            "apps_script_status_code": r.status_code,
            "apps_script_response": r.text
        }
    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }


@app.get("/debug/check-bind")
def debug_check_bind(line_user_id: str):
    result = check_bind(line_user_id)
    return result


def check_bind(line_user_id: str):
    if not APPS_SCRIPT_URL:
        return {"status": "error", "message": "APPS_SCRIPT_URL not set"}

    if not APPS_SCRIPT_SECRET:
        return {"status": "error", "message": "APPS_SCRIPT_SECRET not set"}

    try:
        r = requests.get(
            APPS_SCRIPT_URL,
            params={
                "action": "check_bind",
                "secret": APPS_SCRIPT_SECRET,
                "line_user_id": line_user_id
            },
            timeout=20
        )

        try:
            response_data = r.json()
        except Exception:
            response_data = {"status": "error", "message": r.text}

        return {
            "status": "ok",
            "apps_script_status_code": r.status_code,
            "apps_script_response": response_data
        }

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }


def verify_signature(body: bytes, x_line_signature: str) -> bool:
    if not LINE_CHANNEL_SECRET or not x_line_signature:
        return False

    hash_bytes = hmac.new(
        LINE_CHANNEL_SECRET.encode("utf-8"),
        body,
        hashlib.sha256
    ).digest()

    computed_signature = base64.b64encode(hash_bytes).decode("utf-8")
    return hmac.compare_digest(computed_signature, x_line_signature)


def reply_message(reply_token: str, text: str):
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {LINE_CHANNEL_ACCESS_TOKEN}"
    }
    payload = {
        "replyToken": reply_token,
        "messages": [
            {
                "type": "text",
                "text": text
            }
        ]
    }

    response = requests.post(LINE_REPLY_API, headers=headers, json=payload, timeout=10)
    print("Reply status:", response.status_code, response.text)


@app.post("/webhook")
async def webhook(request: Request, x_line_signature: str = Header(default="")):
    body = await request.body()
    print("RAW BODY:", body.decode("utf-8", errors="replace"))

    if not verify_signature(body, x_line_signature):
        raise HTTPException(status_code=400, detail="Invalid signature")

    data = json.loads(body.decode("utf-8"))
    events = data.get("events", [])

    for event in events:
        event_type = event.get("type")
        source = event.get("source", {})
        line_user_id = source.get("userId", "")

        if event_type == "follow":
            reply_token = event.get("replyToken")
            if reply_token:
                bind_result = check_bind(line_user_id)
                bind_data = bind_result.get("apps_script_response", {})

                if bind_data.get("status") == "found":
                    display_name = bind_data.get("display_name", "同仁")
                    reply_message(reply_token, f"{display_name}您好，您已完成綁定。")
                else:
                    reply_message(reply_token, "您好，您尚未綁定員工身份。請輸入：綁定 員工編號 姓名")

        elif event_type == "message":
            message = event.get("message", {})
            if message.get("type") == "text":
                reply_token = event.get("replyToken")
                user_text = message.get("text", "")

                if reply_token:
                    bind_result = check_bind(line_user_id)
                    bind_data = bind_result.get("apps_script_response", {})

                    if bind_data.get("status") == "found":
                        display_name = bind_data.get("display_name", "同仁")
                        reply_message(
                            reply_token,
                            f"{display_name}您好，您目前已綁定成功。\n您剛剛說的是：{user_text}"
                        )
                    else:
                        reply_message(
                            reply_token,
                            "您尚未綁定員工身份。\n請輸入：綁定 員工編號 姓名"
                        )

    return JSONResponse({"status": "ok"})
