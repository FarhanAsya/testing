#!/usr/bin/env python3
"""Client untuk api.edlink.id dengan x-signature (kuliah.unsia.ac.id).

Algoritma (terverifikasi dari bundle 14_475b2f0.js + HAR):
    msg = body_json + str(timestamp_ms) + nonce   # body persis seperti yang dikirim
    X-Signature = HMAC-SHA256(msg, token).hexdigest()
    X-Timestamp = timestamp_ms (ms sekarang)
    X-Nonce     = uuid4()

token = nilai query param ?t= dari redirect SSO login (juga tersimpan
di cookie 'token' pada domain kuliah.unsia.ac.id).

Pemakaian:
    c = EdlinkClient(token='7c7460f1...')
    r = c.post('/api/v1.4/actions/collect', {
        'category': 'post',
        'action': 'like_post',
        'reference_id': 9523825,
        'u_type': 'u',
        'u_id': None,
        'value': None,
    })
    print(r.status_code, r.text)

Respons API di-encrypt AES-256-CBC (key/IV statis, lihat dec.py):
    plaintext = EdlinkClient.decrypt_response(r.text)
"""

import base64
import hashlib
import hmac
import json
import re
import json
import time
import uuid

import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BASE_URL = 'https://api.edlink.id'
AES_KEY = b'78fab7249a7ce73e578557d350ec4d12'   # 32 byte
AES_IV = b'2dbfb6a1672ef70e'                    # 16 byte


def sign(body: str, token: str, timestamp_ms: int, nonce: str) -> str:
    """Hitung X-Signature. body harus string persis seperti yang dikirim."""
    msg = body + str(timestamp_ms) + nonce
    return hmac.new(token.encode(), msg.encode(), hashlib.sha256).hexdigest()


class EdlinkClient:
    def __init__(self, token: str, base_url: str = BASE_URL, locale: str = 'id'):
        self.token = token
        self.base_url = base_url.rstrip('/')
        self.locale = locale
        self.gmid = None  # user id utk header x-gmid
        self.session = requests.Session()

    def request(self, method: str, path: str, json_body=None, sign_request=True,
                extra_headers=None, **kw) -> requests.Response:
        url = self.base_url + path
        headers = {
            'Content-Type': 'application/json',
            'X-App-Locale': self.locale,
            **(extra_headers or {}),
        }

        data = None
        if json_body is not None:
            # body harus di-serialize dulu; hasil string inilah yang di-HMAC
            data = json.dumps(json_body, separators=(',', ':'))

        if sign_request and data is not None:
            ts = int(time.time() * 1000)
            nonce = str(uuid.uuid4())
            headers['X-Timestamp'] = str(ts)
            headers['X-Nonce'] = nonce
            headers['X-Signature'] = sign(data, self.token, ts, nonce)

        return self.session.request(method, url, data=data, headers=headers, **kw)

    def post(self, path, json_body=None, **kw):
        return self.request('POST', path, json_body=json_body, **kw)

    def get(self, path, **kw):
        return self.request('GET', path, **kw)

    @staticmethod
    def decrypt_response(text: str) -> bytes:
        """Dekripsi respons AES-256-CBC + base64. Gagal jika respons plain JSON."""
        raw = base64.b64decode(text.strip())
        d = Cipher(algorithms.AES(AES_KEY), modes.CBC(AES_IV)).decryptor()
        out = d.update(raw) + d.finalize()
        pad = out[-1]
        if 0 < pad <= 16 and out.endswith(bytes([pad]) * pad):
            out = out[:-pad]
        return out


def encrypt_request(json_obj) -> str:
    """Enkripsi body request (xrqe:1): AES-256-CBC key/IV sama, output base64.
    Dikirim sebagai JSON string: \"<base64>\"."""
    if isinstance(json_obj, (dict, list)):
        data = json.dumps(json_obj, separators=(',', ':'))
    else:
        data = str(json_obj)
    e = Cipher(algorithms.AES(AES_KEY), modes.CBC(AES_IV)).encryptor()
    raw = data.encode()
    pad = 16 - len(raw) % 16
    raw += bytes([pad]) * pad
    return base64.b64encode(e.update(raw) + e.finalize()).decode()


class EdlinkQuiz:
    """Alur quiz (dari HAR: dl/sevimaquiz.har, semua respons ter-enkripsi).

    Flow: start -> (fetch detail) -> answer per soal -> finish -> done -> rank
    UUID di path berasal dari respons start (uuid, quizMemberUuid).
   """

    def __init__(self, client: EdlinkClient):
        self.c = client

    def start(self, quiz_id: int):
        # POST tanpa body; respons: {uuid, quizMemberUuid, sameDevice}
        r = self.c.post(f'/api/v1.4/quiz/start/{quiz_id}')
        return self._dec(r)

    def detail(self, uuid: str, member_uuid: str):
        r = self.c.post(f'/api/v1.4/quiz/{uuid}/{member_uuid}')
        return self._dec(r)

    def answer(self, question_id: int, answer_ids, quiz_member_uuid: str):
        # body ter-enkripsi (xrqe:1); x-gmid = user id gm
        body = encrypt_request({
            'answer_ids': answer_ids,
            'quiz_member_uuid': quiz_member_uuid,
        })
        return self.c.post(
            f'/api/v1.4/quiz/answer/{question_id}',
            extra_headers={'xrqe': '1', 'x-gmid': self.c.gmid or ''},
            sign_request=False, json_body=None,
            data=json.dumps(body),
        )

    def finish(self, uuid: str, member_uuid: str):
        r = self.c.post(f'/api/v1.4/quiz/finish/{uuid}/{member_uuid}')
        return self._dec(r)

    def done(self, uuid: str, member_uuid: str):
        r = self.c.post(f'/api/v1.4/quiz/done/{uuid}/{member_uuid}')
        return self._dec(r)

    def rank(self, quiz_id: int, quiz_member_id: int):
        body = encrypt_request({'qmid': quiz_member_id})
        return self.c.post(f'/api/v1.4/quiz/rank/me/{quiz_id}',
                           extra_headers={'xrqe': '1'}, sign_request=False,
                           json_body=None, data=json.dumps(body))

    def _dec(self, r):
        return json.loads(EdlinkClient.decrypt_response(r.text).decode())


if __name__ == '__main__':
    import os
    tok = os.environ.get('EDLINK_TOKEN')
    if not tok:
        raise SystemExit('set EDLINK_TOKEN (nilai ?t= dari login SSO / cookie "token")')

    # self-check offline: verifikasi sign() terhadap kedua signature di HAR capture
    har = json.load(open('/root/sevima/dl2/sevimaquiz.har'))
    toks = set()
    for e in har['log']['entries']:
        for m in re.finditer(r'[?&]t=([a-f0-9]{40,})', e['request']['url']):
            toks.add(m.group(1))
    ref_tok = sorted(toks)[0]
    for e in har['log']['entries']:
        hh = {x['name'].lower(): x['value'] for x in e['request']['headers']}
        if 'x-signature' not in hh:
            continue
        body = e['request']['postData']['text']
        got = sign(body, ref_tok, int(hh['x-timestamp']), hh['x-nonce'])
        assert got == hh['x-signature'], 'signature mismatch'
    print('sign() OK — match kedua signature HAR')
