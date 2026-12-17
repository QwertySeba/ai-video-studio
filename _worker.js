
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
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  if (a.length !== b.length) return false;

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

async function verifyTelegram(initData, botToken) {
  try {
    if (!initData || !botToken) {
      return { error: "Missing Telegram data or bot token" };
    }

    const params = new URLSearchParams(initData);
    const receivedHash = params.get("hash");

    if (!receivedHash) {
      return { error: "Telegram signature is missing" };
    }

    params.delete("hash");

    const dataCheckString = Array.from(params.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    // Правильный алгоритм Telegram:
    // HMAC_SHA256(key=BOT_TOKEN, message="WebAppData")
    const secretKey = await hmac(botToken, "WebAppData");

    // Затем HMAC_SHA256(key=secretKey, message=dataCheckString)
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

    if (authDate > now + 30) {
      return { error: "Authentication date is in the future" };
    }

    if (now - authDate > 86400) {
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
    return { error: "Could not process Telegram authentication data" };
  }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/auth/telegram") {
      if (request.method !== "POST") {
        return json({ error: "Method not allowed" }, 405);
      }

      if (!env.BOT_TOKEN) {
        return json({ error: "BOT_TOKEN is not configured" }, 503);
      }

      const initData = request.headers.get(
        "X-Telegram-Init-Data"
      );

      if (!initData) {
        return json({ error: "Telegram data was not received" }, 401);
      }

      if (initData.length > 10000) {
        return json({ error: "Telegram data is too large" }, 413);
      }

      const result = await verifyTelegram(
        initData,
        env.BOT_TOKEN
      );

      if (!result.user) {
        return json({ error: result.error }, 401);
      }

      return json({
        ok: true,
        user: {
          id: result.user.id,
          first_name: result.user.first_name || "",
          last_name: result.user.last_name || "",
          username: result.user.username || "",
          language_code: result.user.language_code || ""
        }
      });
    }

    return env.ASSETS.fetch(request);
  }
};
