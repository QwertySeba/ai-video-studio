
const SUPABASE_URL = "https://jdzhromxxeabtthheclz.supabase.co";
const encoder = new TextEncoder();

// --------------------
// Общие функции
// --------------------

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

async function hmac(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    typeof key === "string" ? encoder.encode(key) : key,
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
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (
    typeof a !== "string" ||
    typeof b !== "string" ||
    a.length !== b.length
  ) {
    return false;
  }

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

function createReferralCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));

  return Array.from(
    bytes,
    byte => byte.toString(16).padStart(2, "0")
  ).join("").toUpperCase();
}

// --------------------
// Проверка Telegram
// --------------------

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
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    const secretKey = await hmac("WebAppData", botToken);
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

    if (
      !user ||
      !user.id ||
      !Number.isSafeInteger(Number(user.id)) ||
      Number(user.id) <= 0
    ) {
      return { error: "Invalid Telegram user" };
    }

    return { user };

  } catch (error) {
    console.error("Telegram verification error:", error);

    return {
      error: "Could not process Telegram authentication data"
    };
  }
}

// --------------------
// Supabase API
// --------------------

async function supabaseRequest(env, path, options = {}) {
  const key = env.SUPABASE_SERVICE_ROLE_KEY;

  if (!key) {
    throw new Error("SUPABASE_SECRET_MISSING");
  }

  const response = await fetch(
    `${SUPABASE_URL}/rest/v1/${path}`,
    {
      ...options,
      headers: {
        "apikey": key,
        "Content-Type": "application/json",
        "Accept": "application/json",
        ...(options.headers || {})
      },
      cache: "no-store"
    }
  );

  const responseText = await response.text();

  let data = null;

  if (responseText) {
    try {
      data = JSON.parse(responseText);
    } catch {
      data = responseText;
    }
  }

  if (!response.ok) {
    console.error("Supabase request failed", {
      status: response.status,
      body: typeof data === "string"
        ? data.slice(0, 500)
        : data
    });

    throw new Error("SUPABASE_REQUEST_FAILED");
  }

  return data;
}

// --------------------
// Создание и получение пользователя
// --------------------

async function getOrCreateAppUser(env, telegramUser) {
  const telegramId = String(telegramUser.id);

  const firstName = String(
    telegramUser.first_name || ""
  ).slice(0, 256);

  const lastName = String(
    telegramUser.last_name || ""
  ).slice(0, 256);

  const username = telegramUser.username
    ? String(telegramUser.username).slice(0, 256)
    : null;

  const languageCode = telegramUser.language_code
    ? String(telegramUser.language_code).slice(0, 32)
    : null;

  let appUser = null;

  // Создаём пользователя.
  // on_conflict=telegram_id предотвращает ошибку
  // при повторном входе существующего пользователя.

  for (let attempt = 0; attempt < 3 && !appUser; attempt++) {
    await supabaseRequest(
      env,
      "app_users?on_conflict=telegram_id",
      {
        method: "POST",
        headers: {
          "Prefer": "resolution=ignore-duplicates,return=minimal"
        },
        body: JSON.stringify({
          telegram_id: telegramId,
          username,
          first_name: firstName,
          last_name: lastName,
          language_code: languageCode,
          referral_code: createReferralCode()
        })
      }
    );

    // Получаем существующего или только что созданного пользователя.

    const rows = await supabaseRequest(
      env,
      `app_users?telegram_id=eq.${encodeURIComponent(telegramId)}&select=id,telegram_id,username,first_name,last_name,language_code,referral_code,created_at&limit=1`,
      {
        method: "GET"
      }
    );

    appUser = Array.isArray(rows) ? rows[0] : null;
  }

  if (!appUser) {
    throw new Error("APP_USER_CREATE_FAILED");
  }

  // Обновляем профиль Telegram.
  // referral_code и referred_by_user_id не трогаем.

  await supabaseRequest(
    env,
    `app_users?id=eq.${encodeURIComponent(appUser.id)}`,
    {
      method: "PATCH",
      headers: {
        "Prefer": "return=minimal"
      },
      body: JSON.stringify({
        username,
        first_name: firstName,
        last_name: lastName,
        language_code: languageCode,
        updated_at: new Date().toISOString()
      })
    }
  );

  // Создаём личный кошелёк, если его ещё нет.

  await supabaseRequest(
    env,
    "wallets",
    {
      method: "POST",
      headers: {
        "Prefer": "resolution=ignore-duplicates,return=minimal"
      },
      body: JSON.stringify({
        user_id: appUser.id
      })
    }
  );

  // Получаем реальный баланс.

  const wallets = await supabaseRequest(
    env,
    `wallets?user_id=eq.${encodeURIComponent(appUser.id)}&select=balance_stars&limit=1`,
    {
      method: "GET"
    }
  );

  const wallet = Array.isArray(wallets)
    ? wallets[0]
    : null;

  if (!wallet) {
    throw new Error("WALLET_CREATE_FAILED");
  }

  return {
    id: appUser.id,
    telegram_id: telegramId,
    first_name: firstName,
    last_name: lastName,
    username: username || "",
    language_code: languageCode || "",
    referral_code: appUser.referral_code,
    balance_stars: Number(wallet.balance_stars || 0),
    created_at: appUser.created_at
  };
}

// --------------------
// Главный обработчик
// --------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Telegram авторизация

    if (url.pathname === "/api/auth/telegram") {
      if (request.method !== "POST") {
        return json(
          { error: "Method not allowed" },
          405
        );
      }

      if (!env.BOT_TOKEN) {
        return json(
          { error: "BOT_TOKEN is not configured" },
          503
        );
      }

      if (!env.SUPABASE_SERVICE_ROLE_KEY) {
        return json(
          { error: "Supabase server secret is not configured" },
          503
        );
      }

      const initData = request.headers.get(
        "X-Telegram-Init-Data"
      );

      if (!initData) {
        return json(
          { error: "Telegram data was not received" },
          401
        );
      }

      if (initData.length > 10000) {
        return json(
          { error: "Telegram data is too large" },
          413
        );
      }

      const verified = await verifyTelegram(
        initData,
        env.BOT_TOKEN
      );

      if (!verified.user) {
        return json(
          { error: verified.error },
          401
        );
      }

      try {
        const user = await getOrCreateAppUser(
          env,
          verified.user
        );

        return json({
          ok: true,
          user
        });

      } catch (error) {
        console.error(
          "Telegram user registration failed:",
          error.message
        );

        if (error.message === "SUPABASE_SECRET_MISSING") {
          return json(
            { error: "Supabase server secret is not configured" },
            503
          );
        }

        return json(
          {
            error: "Could not save the Telegram profile. Please try again."
          },
          502
        );
      }
    }

    // Остальные запросы обслуживаются статическими файлами.

    return env.ASSETS.fetch(request);
  }
};
