
const encoder = new TextEncoder();

async function hmac(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? encoder.encode(key) : key,
    { name: "HMAC", hash: "SHA-256" },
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
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

async function verifyTelegram(initData, botToken) {
  try {
    if (!initData) {
      return { error: "Missing Telegram data" };
    }

    const params = new URLSearchParams(initData);
    const receivedHash = params.get("hash");

    if (!receivedHash) {
      return { error: "Telegram signature is missing" };
    }

    params.delete("hash");

    const dataCheckString = Array.from(params.entries())
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    // ВАЖНО: ключ — BOT_TOKEN, сообщение — WebAppData
    const secretKey = await hmac(
      botToken,
      "WebAppData"
    );

    const calculatedHash = toHex(
      await hmac(secretKey, dataCheckString)
    );

    if (!safeEqual(calculatedHash, receivedHash)) {
      return { error: "Telegram signature is invalid" };
    }

    const authDate = Number(params.get("auth_date"));
    const now = Math.floor(Date.now() / 1000);

    if (!Number.isFinite(authDate) || authDate <= 0) {
      return { error: "Invalid authentication date" };
    }

    if (authDate > now + 30 || now - authDate > 86400) {
      return { error: "Telegram authentication has expired" };
    }

    const userData = params.get("user");

    if (!userData) {
      return { error: "Telegram user data is missing" };
    }

    const user = JSON.parse(userData);

    if (!user || !user.id) {
      return { error: "Invalid Telegram user" };
    }

    return { user };

  } catch (error) {
    return { error: "Authentication processing error" };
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
          { error: "BOT_TOKEN is not configured" },
          { status: 503 }
        );
      }

      const initData = request.headers.get(
        "X-Telegram-Init-Data"
      );

      if (!initData) {
        return Response.json(
          { error: "Telegram data was not received" },
          { status: 401 }
        );
      }

      if (initData.length > 10000) {
        return Response.json(
          { error: "Telegram data is too large" },
          { status: 413 }
        );
      }

      const result = await verifyTelegram(
        initData,
        env.BOT_TOKEN
      );

      if (!result.user) {
        return Response.json(
          { error: result.error },
          { status: 401 }
        );
      }

      return Response.json({
        ok: true,
        user: {
          id: result.user.id,
          first_name: result.user.first_name || "",
          username: result.user.username || ""
        }
      });
    }

    return env.ASSETS.fetch(request);
  }
};
