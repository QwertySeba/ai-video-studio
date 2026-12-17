
const encoder = new TextEncoder();

async function hmac(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? encoder.encode(key) : key,
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      cryptoKey,
      encoder.encode(message)
    )
  );
}

function toHex(bytes) {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  if (a.length !== b.length) {
    return false;
  }

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

async function verifyTelegram(initData, botToken) {
  try {
    if (!initData || !botToken) return null;

    const params = new URLSearchParams(initData);
    const receivedHash = params.get("hash");

    if (!receivedHash) return null;

    params.delete("hash");

    const dataCheckString = Array.from(params.entries())
      .sort(([a], [b]) => {
        if (a < b) return -1;
        if (a > b) return 1;
        return 0;
      })
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    // Telegram Web App signature verification
    const secretKey = await hmac(
      "WebAppData",
      botToken
    );

    const calculatedHash = toHex(
      await hmac(secretKey, dataCheckString)
    );

    if (!safeEqual(calculatedHash, receivedHash)) {
      return null;
    }

    const authDate = Number(params.get("auth_date"));
    const now = Math.floor(Date.now() / 1000);

    if (
      !Number.isFinite(authDate) ||
      authDate <= 0 ||
      authDate > now + 30 ||
      now - authDate > 86400
    ) {
      return null;
    }

    const userData = params.get("user");

    if (!userData) return null;

    const user = JSON.parse(userData);

    if (!user || !user.id) return null;

    return user;
  } catch (error) {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/auth/telegram") {
      if (request.method !== "POST") {
        return Response.json(
          { error: "Method not allowed" },
          { status: 405 }
        );
      }

      if (!env.BOT_TOKEN) {
        return Response.json(
          { error: "Server is not configured" },
          { status: 503 }
        );
      }

      const initData = request.headers.get(
        "X-Telegram-Init-Data"
      );

      if (!initData) {
        return Response.json(
          { error: "Missing Telegram data" },
          { status: 401 }
        );
      }

      if (initData.length > 10000) {
        return Response.json(
          { error: "Telegram data is too large" },
          { status: 413 }
        );
      }

      const user = await verifyTelegram(
        initData,
        env.BOT_TOKEN
      );

      if (!user) {
        return Response.json(
          { error: "Invalid Telegram authentication" },
          { status: 401 }
        );
      }

      return Response.json({
        ok: true,
        user: {
          id: user.id,
          first_name: user.first_name || "",
          username: user.username || ""
        }
      });
    }

    return env.ASSETS.fetch(request);
  }
};
