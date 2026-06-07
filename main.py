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
    return check_bind(line_user_id)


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


def bind_employee(line_user_id: str, employee_id: str, employee_name: str):
    if not APPS_SCRIPT_URL:
        return {"status": "error", "message": "APPS_SCRIPT_URL not set"}

    if not APPS_SCRIPT_SECRET:
        return {"status": "error", "message": "APPS_SCRIPT_SECRET not set"}

    try:
        r = requests.get(
            APPS_SCRIPT_URL,
            params={
                "action": "bind_employee",
                "secret": APPS_SCRIPT_SECRET,
                "line_user_id": line_user_id,
                "employee_id": employee_id,
                "employee_name": employee_name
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
                    reply_message(reply_token, "您尚未綁定員工身份。\n請輸入：綁定 員工編號 姓名")

        elif event_type == "message":
            message = event.get("message", {})
            if message.get("type") == "text":
                reply_token = event.get("replyToken")
                user_text = message.get("text", "").strip()

                if not reply_token:
                    continue

                if user_text.startswith("綁定"):
                    parts = user_text.split(maxsplit=2)

                    if len(parts) < 3:
                        reply_message(reply_token, "綁定格式錯誤。\n請輸入：綁定 員工編號 姓名")
                        continue

                    employee_id = parts[1].strip()
                    employee_name = parts[2].strip()

                    bind_result = bind_employee(line_user_id, employee_id, employee_name)
                    bind_data = bind_result.get("apps_script_response", {})

                    bind_status = bind_data.get("status")

                    if bind_status == "success":
                        display_name = bind_data.get("display_name", employee_name)
                        reply_message(reply_token, f"{display_name}您好，已完成綁定。")
                    elif bind_status == "already_bound_same_user":
                        display_name = bind_data.get("display_name", employee_name)
                        reply_message(reply_token, f"{display_name}您好，您已經完成綁定。")
                    elif bind_status == "already_bound_to_other":
                        reply_message(reply_token, "此員工資料已綁定其他 LINE 帳號，請聯絡管理員。")
                    elif bind_status == "inactive":
                        reply_message(reply_token, "此員工目前非在職狀態，無法綁定。")
                    elif bind_status == "not_found":
                        reply_message(reply_token, "員工編號或姓名不符，請重新確認。")
                    else:
                        reply_message(reply_token, "綁定失敗，請稍後再試或聯絡管理員。")

                    continue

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
