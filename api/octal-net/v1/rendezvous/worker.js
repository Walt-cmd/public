
import { DurableObject } from "cloudflare:workers";

/*
 * OCTAL-NET Ω — RENDEZVOUS API V1
 * Project: OCTAL-ARK / OCTAL-NET
 * Author: Walter Camael Register
 * Endpoint: https://walt-cmd.win/api/octal-net/v1/
 *
 * ROLE:
 *   Ephemeral peer discovery and WebRTC signaling.
 *
 * DOES NOT:
 *   Store content, broker compute, issue identities,
 *   establish trust, or authorize content access.
 *
 * STORAGE:
 *   Cloudflare Durable Objects.
 *
 * CRYPTOGRAPHY:
 *   ECDSA P-256 / SHA-256
 */

const API_PREFIX = "/api/octal-net/v1";

const MAX_JSON = 20000;
const MAX_SIGNAL = 150000;

const PEER_TTL = 90000;
const SIGNAL_TTL = 90000;
const NONCE_TTL = 180000;

const CHECKIN_INTERVAL = 5000;

const encoder = new TextEncoder();

/* =====================================================
   HTTP RESPONSE UTILITIES
===================================================== */

function responseHeaders(env, request) {

    const origin = request.headers.get("Origin");

    const allowed =
        env.ALLOWED_ORIGIN ||
        "https://walt-cmd.win";

    const headers = {

        "Content-Type":
            "application/json; charset=utf-8",

        "Cache-Control": "no-store",

        "X-Content-Type-Options": "nosniff",

        "Vary": "Origin"

    };

    if (origin === allowed) {

        headers["Access-Control-Allow-Origin"] =
            allowed;

        headers["Access-Control-Allow-Methods"] =
            "GET,POST,OPTIONS";

        headers["Access-Control-Allow-Headers"] =
            "Content-Type";

        headers["Access-Control-Max-Age"] =
            "86400";

    }

    return headers;
}

function json(env, request, data, status = 200) {

    return new Response(

        JSON.stringify(data),

        {
            status,
            headers: responseHeaders(env, request)
        }

    );

}

/* =====================================================
   CANONICAL JSON
===================================================== */

function canonical(value) {

    if (
        value === null ||
        typeof value !== "object"
    ) {

        return JSON.stringify(value);

    }

    if (Array.isArray(value)) {

        return "[" +
            value.map(canonical).join(",") +
            "]";

    }

    return "{" +

        Object.keys(value)
            .sort()
            .map(key =>
                JSON.stringify(key) +
                ":" +
                canonical(value[key])
            )
            .join(",") +

        "}";

}

/* =====================================================
   CRYPTOGRAPHIC UTILITIES
===================================================== */

function fromBase64(value) {

    if (
        typeof value !== "string" ||
        value.length > 2048
    ) {

        throw new Error("Invalid Base64");

    }

    const raw = atob(value);

    return Uint8Array.from(
        raw,
        c => c.charCodeAt(0)
    );

}

function toHex(buffer) {

    return [...new Uint8Array(buffer)]

        .map(value =>
            value.toString(16).padStart(2, "0")
        )

        .join("");

}

/*
 * Only public P-256 JWKs are accepted.
 * Private key material must never be transmitted.
 */

function validPublicJwk(jwk) {

    return (

        !!jwk &&

        jwk.kty === "EC" &&

        jwk.crv === "P-256" &&

        typeof jwk.x === "string" &&

        typeof jwk.y === "string" &&

        !("d" in jwk) &&

        Object.keys(jwk).every(key =>
            [
                "kty",
                "crv",
                "x",
                "y",
                "ext",
                "key_ops"
            ].includes(key)
        )

    );

}

/*
 * Verify ECDSA signature.
 *
 * Signature covers canonical JSON with
 * the signature property excluded.
 */

async function verifySigned(body, jwk) {

    if (
        !body ||
        typeof body.signature !== "string" ||
        !validPublicJwk(jwk)
    ) {

        return false;

    }

    const {
        signature,
        ...payload
    } = body;

    try {

        const key =
            await crypto.subtle.importKey(

                "jwk",

                jwk,

                {
                    name: "ECDSA",
                    namedCurve: "P-256"
                },

                false,

                ["verify"]

            );

        return await crypto.subtle.verify(

            {
                name: "ECDSA",
                hash: "SHA-256"
            },

            key,

            fromBase64(signature),

            encoder.encode(canonical(payload))

        );

    } catch {

        return false;

    }

}

/*
 * Device identity is derived from its public JWK.
 */

async function validDeviceId(jwk, deviceId) {

    if (

        typeof deviceId !== "string" ||

        !/^[a-f0-9]{64}$/.test(deviceId) ||

        !validPublicJwk(jwk)

    ) {

        return false;

    }

    const digest =
        await crypto.subtle.digest(

            "SHA-256",

            encoder.encode(canonical(jwk))

        );

    return toHex(digest) === deviceId;

}

/* =====================================================
   VALIDATION UTILITIES
===================================================== */

function validTimestamp(value, now) {

    return (

        Number.isFinite(value) &&

        Math.abs(now - value) <= 120000

    );

}

function validNonce(value) {

    return (

        typeof value === "string" &&

        /^[A-Za-z0-9_-]{16,128}$/.test(value)

    );

}

async function readJson(request, limit) {

    const contentType =
        request.headers.get("Content-Type") || "";

    if (
        !contentType
            .toLowerCase()
            .includes("application/json")
    ) {

        return {
            error: "content_type_required"
        };

    }

    const text = await request.text();

    if (text.length > limit) {

        return {
            error: "payload_too_large"
        };

    }

    try {

        return {
            body: JSON.parse(text)
        };

    } catch {

        return {
            error: "invalid_json"
        };

    }

}

/* =====================================================
   CAPABILITY FILTER
===================================================== */

function sanitizeCapabilities(value) {

    if (
        !value ||
        typeof value !== "object" ||
        Array.isArray(value)
    ) {

        return {};

    }

    const allowed = [

        "webrtc",

        "dataChannel",

        "storeLocal",

        "relayWhileActive",

        "dtnGateway"

    ];

    const result = {};

    for (const key of allowed) {

        if (typeof value[key] === "boolean") {

            result[key] = value[key];

        }

    }

    return result;

}

/* =====================================================
   CLOUDFLARE WORKER ENTRY POINT
===================================================== */

export default {

    async fetch(request, env) {

        const url = new URL(request.url);

        if (
            !url.pathname.startsWith(
                API_PREFIX + "/"
            )
        ) {

            return json(
                env,
                request,
                { error: "not_found" },
                404
            );

        }

        const origin =
            request.headers.get("Origin");

        const allowed =
            env.ALLOWED_ORIGIN ||
            "https://walt-cmd.win";

        if (origin && origin !== allowed) {

            return json(
                env,
                request,
                { error: "origin_not_allowed" },
                403
            );

        }

        if (request.method === "OPTIONS") {

            return new Response(

                null,

                {
                    status: 204,
                    headers: responseHeaders(env, request)
                }

            );

        }

        const id =
            env.HUB.idFromName(
                "octal-net-global-rendezvous"
            );

        const hub =
            env.HUB.get(id);

        return hub.fetch(request);

    }

};

/* =====================================================
   RENDEZVOUS DURABLE OBJECT
===================================================== */

export class RendezvousHub
    extends DurableObject {

    constructor(ctx, env) {

        super(ctx, env);

        this.ctx = ctx;

        this.env = env;

    }

    /* -----------------------------------------------
       EXPIRATION AND CLEANUP
    ------------------------------------------------ */

    async sweep(now = Date.now()) {

        const prefixes = [

            "peer:",

            "signal:",

            "nonce:"

        ];

        for (const prefix of prefixes) {

            const records =
                await this.ctx.storage.list({

                    prefix,

                    limit: 1000

                });

            for (const [key, value] of records) {

                if (
                    !value ||
                    value.expiresAt <= now
                ) {

                    await this.ctx.storage.delete(key);

                }

            }

        }

    }

    /* -----------------------------------------------
       NONCE REPLAY PROTECTION
    ------------------------------------------------ */

    async consumeNonce(
        deviceId,
        nonce,
        now
    ) {

        if (!validNonce(nonce)) {

            return false;

        }

        const key =
            `nonce:${deviceId}:${nonce}`;

        const existing =
            await this.ctx.storage.get(key);

        if (existing) {

            return false;

        }

        await this.ctx.storage.put(

            key,

            {
                expiresAt: now + NONCE_TTL
            }

        );

        return true;

    }

    /* -----------------------------------------------
       API ROUTER
    ------------------------------------------------ */

    async fetch(request) {

        const url = new URL(request.url);

        const path =
            url.pathname.slice(API_PREFIX.length) || "/";

        const now = Date.now();

        await this.sweep(now);

        if (
            path === "/health" &&
            request.method === "GET"
        ) {

            return json(
                this.env,
                request,
                {

                    service: "OCTAL-NET rendezvous",

                    version: 1,

                    status: "ok",

                    role: "ephemeral-signaling-only",

                    dataPlane: false,

                    contentStorage: false,

                    computeBroker: false,

                    trustAuthority: false,

                    peerTtlSeconds: 90,

                    signalTtlSeconds: 90,

                    serverTime: now

                }
            );

        }

        if (
            path === "/checkin" &&
            request.method === "POST"
        ) {

            return this.checkin(request, now);

        }

        if (
            path === "/peers" &&
            request.method === "GET"
        ) {

            return this.peers(url, request, now);

        }

        if (
            path === "/signal" &&
            request.method === "POST"
        ) {

            return this.signal(request, now);

        }

        if (
            path === "/signal/poll" &&
            request.method === "POST"
        ) {

            return this.poll(request, now);

        }

        return json(
            this.env,
            request,
            { error: "not_found" },
            404
        );

    }

    /* =================================================
       PEER CHECK-IN
    ================================================= */

    async checkin(request, now) {

        const parsed =
            await readJson(request, MAX_JSON);

        if (parsed.error) {

            return json(
                this.env,
                request,
                { error: parsed.error },

                parsed.error === "payload_too_large"
                    ? 413
                    : 400

            );

        }

        const b = parsed.body;

        if (

            !b ||

            typeof b !== "object" ||

            !validPublicJwk(b.publicJwk) ||

            !["full", "light"].includes(b.mode) ||

            !validTimestamp(b.timestamp, now) ||

            !Number.isFinite(b.expiresAt) ||

            b.expiresAt <= now ||

            b.expiresAt > now + PEER_TTL ||

            typeof b.label !== "string" ||

            b.label.length > 64 ||

            !await validDeviceId(
                b.publicJwk,
                b.deviceId
            )

        ) {

            return json(
                this.env,
                request,
                { error: "invalid_checkin" },
                400
            );

        }

        if (
            !await verifySigned(
                b,
                b.publicJwk
            )
        ) {

            return json(
                this.env,
                request,
                { error: "signature_invalid" },
                401
            );

        }

        if (
            !await this.consumeNonce(
                b.deviceId,
                b.nonce,
                now
            )
        ) {

            return json(
                this.env,
                request,
                {
                    error: "replayed_or_invalid_nonce"
                },
                409
            );

        }

        const key =
            `peer:${b.deviceId}`;

        const old =
            await this.ctx.storage.get(key);

        if (
            old &&
            now - old.timestamp < CHECKIN_INTERVAL
        ) {

            return json(
                this.env,
                request,
                {

                    error: "rate_limited",

                    retryAfterMs:
                        CHECKIN_INTERVAL -
                        (now - old.timestamp)

                },
                429
            );

        }

        const record = {

            deviceId: b.deviceId,

            publicJwk: b.publicJwk,

            label: b.label,

            mode: b.mode,

            capabilities:
                sanitizeCapabilities(b.capabilities),

            timestamp: now,

            expiresAt: Math.min(
                b.expiresAt,
                now + PEER_TTL
            )

        };

        await this.ctx.storage.put(
            key,
            record
        );

        return json(
            this.env,
            request,
            {

                accepted: true,

                deviceId: b.deviceId,

                expiresAt: record.expiresAt,

                serverTime: now

            }
        );

    }

    /* =================================================
       PEER DISCOVERY
    ================================================= */

    async peers(url, request, now) {

        const requester =
            url.searchParams.get("deviceId") || "";

        if (
            requester &&
            !/^[a-f0-9]{64}$/.test(requester)
        ) {

            return json(
                this.env,
                request,
                { error: "invalid_device_id" },
                400
            );

        }

        const all =
            await this.ctx.storage.list({

                prefix: "peer:",

                limit: 500

            });

        const peers = [...all.values()]

            .filter(peer =>

                peer &&

                peer.deviceId !== requester &&

                peer.expiresAt > now

            )

            .map(peer => ({

                deviceId: peer.deviceId,

                publicJwk: peer.publicJwk,

                label: peer.label,

                mode: peer.mode,

                capabilities: peer.capabilities,

                timestamp: peer.timestamp,

                expiresAt: peer.expiresAt

            }));

        return json(
            this.env,
            request,
            {

                peers,

                serverTime: now,

                ttlSeconds: PEER_TTL / 1000

            }
        );

    }

    /* =================================================
       WEBRTC SIGNALING
    ================================================= */

    async signal(request, now) {

        const parsed =
            await readJson(request, MAX_SIGNAL);

        if (parsed.error) {

            return json(
                this.env,
                request,
                { error: parsed.error },

                parsed.error === "payload_too_large"
                    ? 413
                    : 400

            );

        }

        const b = parsed.body;

        if (

            !b ||

            typeof b !== "object" ||

            !/^[a-f0-9]{64}$/.test(b.from || "") ||

            !/^[a-f0-9]{64}$/.test(b.to || "") ||

            b.from === b.to ||

            !["offer", "answer", "candidate"].includes(b.kind) ||

            !validTimestamp(b.timestamp, now) ||

            typeof b.payload !== "object" ||

            b.payload === null

        ) {

            return json(
                this.env,
                request,
                { error: "invalid_signal" },
                400
            );

        }

        const sender =
            await this.ctx.storage.get(
                `peer:${b.from}`
            );

        const recipient =
            await this.ctx.storage.get(
                `peer:${b.to}`
            );

        if (

            !sender ||

            sender.expiresAt <= now ||

            !recipient ||

            recipient.expiresAt <= now

        ) {

            return json(
                this.env,
                request,
                { error: "peer_not_active" },
                404
            );

        }

        if (
            !await verifySigned(
                b,
                sender.publicJwk
            )
        ) {

            return json(
                this.env,
                request,
                { error: "signature_invalid" },
                401
            );

        }

        if (
            !await this.consumeNonce(
                b.from,
                b.nonce,
                now
            )
        ) {

            return json(
                this.env,
                request,
                {
                    error: "replayed_or_invalid_nonce"
                },
                409
            );

        }

        const key =

            `signal:${b.to}:` +

            String(now).padStart(13, "0") +

            `:${crypto.randomUUID()}`;

        const record = {

            from: b.from,

            to: b.to,

            kind: b.kind,

            payload: b.payload,

            timestamp: b.timestamp,

            expiresAt: now + SIGNAL_TTL

        };

        await this.ctx.storage.put(
            key,
            record
        );

        return json(
            this.env,
            request,
            {

                accepted: true,

                expiresAt: record.expiresAt,

                serverTime: now

            }
        );

    }

    /* =================================================
       SIGNAL POLLING
    ================================================= */

    async poll(request, now) {

        const parsed =
            await readJson(request, MAX_JSON);

        if (parsed.error) {

            return json(
                this.env,
                request,
                { error: parsed.error },

                parsed.error === "payload_too_large"
                    ? 413
                    : 400

            );

        }

        const b = parsed.body;

        if (

            !b ||

            typeof b !== "object" ||

            !/^[a-f0-9]{64}$/.test(b.deviceId || "") ||

            !validTimestamp(b.timestamp, now)

        ) {

            return json(
                this.env,
                request,
                { error: "invalid_poll" },
                400
            );

        }

        const peer =
            await this.ctx.storage.get(
                `peer:${b.deviceId}`
            );

        if (
            !peer ||
            peer.expiresAt <= now
        ) {

            return json(
                this.env,
                request,
                { error: "peer_not_active" },
                401
            );

        }

        if (
            !await verifySigned(
                b,
                peer.publicJwk
            )
        ) {

            return json(
                this.env,
                request,
                { error: "signature_invalid" },
                401
            );

        }

        if (
            !await this.consumeNonce(
                b.deviceId,
                b.nonce,
                now
            )
        ) {

            return json(
                this.env,
                request,
                {
                    error: "replayed_or_invalid_nonce"
                },
                409
            );

        }

        const all =
            await this.ctx.storage.list({

                prefix: `signal:${b.deviceId}:`,

                limit: 100

            });

        const messages = [...all.entries()]

            .sort((a, b) =>
                a[1].timestamp - b[1].timestamp
            )

            .slice(0, 50);

        for (const [key] of messages) {

            await this.ctx.storage.delete(key);

        }

        return json(
            this.env,
            request,
            {

                messages:
                    messages.map(([, value]) => value),

                serverTime: now

            }
        );

    }

}
