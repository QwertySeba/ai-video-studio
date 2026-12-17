
const encoder = new TextEncoder();

async function hmac(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(message))
  );
}

function toHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function verifyTelegram(initData, botToken) {
  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash");

  if (!receivedHash) return null;

  params.delete("hash");

  const dataCheckString = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secretKey = await hmac(
    encoder.encode("WebAppData"),
    botToken
  );

  const calculatedHash = toHex(
    await hmac(secretKey, dataCheckString)
  );

  if (calculatedHash !== receivedHash) return null;

  const authDate = Number(params.get("auth_date"));

  if (!authDate || Math.abs(Date.now() / 1000 - authDate) > 86400) {
    return null;
  }

  try {
    return JSON.parse(params.get("user") || "null");
  } catch {
    return null;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/auth/telegram") {
      if (request.method !== "POST") {
        return Response.json({ error: "Method not allowed" }, { status: 405 });
      }

      if (!env.BOT_TOKEN) {
        return Response.json(
          { error: "Server is not configured" },
          { status: 503 }
        );
      }

      const initData = request.headers.get("X-Telegram-Init-Data");

      if (!initData) {
        return Response.json({ error: "Missing Telegram data" }, { status: 401 });
      }

      const user = await verifyTelegram(initData, env.BOT_TOKEN);

      if (!user || !user.id) {
        return Response.json({ error: "Invalid Telegram authentication" }, { status: 401 });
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

