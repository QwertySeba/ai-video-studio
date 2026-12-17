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
// Bucket.ru S3 — AWS Signature V4
// --------------------

function s3EncodePath(path) {
  return path.split("/").map(part =>
    encodeURIComponent(part).replace(/[!'()*]/g, c =>
      "%" + c.charCodeAt(0).toString(16).toUpperCase()
    )
  ).join("/");
}

async function sha256Hex(value) {
  const bytes = typeof value === "string" ? encoder.encode(value) : value;
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

async function s3Request(env, method, key, body = "") {
  const endpoint = String(env.BUCKET_S3_ENDPOINT || "").replace(/\/+$/, "");
  const accessKey = env.BUCKET_S3_ACCESS_KEY;
  const secretKey = env.BUCKET_S3_SECRET_KEY;
  const bucket = env.BUCKET_S3_BUCKET;
  const region = env.BUCKET_S3_REGION;

  if (!endpoint || !accessKey || !secretKey || !bucket || !region) {
    throw new Error("S3_CONFIGURATION_MISSING");
  }

  const endpointUrl = new URL(endpoint);
  const canonicalUri = "/" + s3EncodePath(bucket) + "/" + s3EncodePath(key);
  const url = endpoint + canonicalUri;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = await sha256Hex(body);
  const host = endpointUrl.host;
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";

  const canonicalHeaders =
    "host:" + host + "\n" +
    "x-amz-content-sha256:" + payloadHash + "\n" +
    "x-amz-date:" + amzDate + "\n";

  const canonicalRequest =
    method + "\n" +
    canonicalUri + "\n" +
    "" + "\n" +
    canonicalHeaders +
    signedHeaders + "\n" +
    payloadHash;

  const scope = dateStamp + "/" + region + "/s3/aws4_request";

  const stringToSign =
    "AWS4-HMAC-SHA256\n" +
    amzDate + "\n" +
    scope + "\n" +
    await sha256Hex(canonicalRequest);

  const kDate = await hmac("AWS4" + secretKey, dateStamp);
  const kRegion = await hmac(kDate, region);
  const kService = await hmac(kRegion, "s3");
  const kSigning = await hmac(kService, "aws4_request");
  const signature = toHex(await hmac(kSigning, stringToSign));

  const authorization =
    "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope +
    ", SignedHeaders=" + signedHeaders +
    ", Signature=" + signature;

  return fetch(url, {
    method,
    headers: {
      "Authorization": authorization,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate
    },
    body: method === "PUT" ? body : undefined,
    redirect: "manual"
  });
}

async function testBucketConnection(env) {
  const key = "diagnostics/connection-test-" + crypto.randomUUID() + ".txt";
  const content = "AI Video Studio Bucket.ru connection test";

  const checks = {
    put: false,
    get: false,
    head: false,
    delete: false,
    cleanup: false
  };

  let objectMayExist = false;

  try {
    const put = await s3Request(env, "PUT", key, content);
    checks.put = put.ok;
    objectMayExist = put.ok;
    await put.body?.cancel();

    if (!put.ok) return checks;

    const get = await s3Request(env, "GET", key);

    if (get.ok) {
      checks.get = (await get.text()) === content;
    } else {
      await get.body?.cancel();
    }

    const head = await s3Request(env, "HEAD", key);
    checks.head = head.ok;
    await head.body?.cancel();

    const del = await s3Request(env, "DELETE", key);
    checks.delete = del.ok;

    if (checks.delete) objectMayExist = false;

    await del.body?.cancel();

    if (!objectMayExist) {
      const afterDelete = await s3Request(env, "HEAD", key);
      checks.cleanup = afterDelete.status === 404;
      await afterDelete.body?.cancel();
    }

    return checks;

  } finally {
    if (objectMayExist) {
      try {
        const cleanup = await s3Request(env, "DELETE", key);
        checks.cleanup = cleanup.ok;
        await cleanup.body?.cancel();
      } catch {
        checks.cleanup = false;
      }
    }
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

    // Закрытая диагностика Bucket.ru — только владелец приложения.

    if (url.pathname === "/api/storage/test") {
      if (request.method !== "POST") {
        return json({ error: "Method not allowed" }, 405);
      }

      if (!env.BOT_TOKEN) {
        return json({ error: "Telegram authentication is not configured" }, 503);
      }

      const initData = request.headers.get("X-Telegram-Init-Data");

      if (!initData || initData.length > 10000) {
        return json({ error: "Telegram authentication required" }, 401);
      }

      const verified = await verifyTelegram(initData, env.BOT_TOKEN);

      if (!verified.user) {
        return json({ error: "Telegram authentication failed" }, 401);
      }

      if (String(verified.user.id) !== "8042163572") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        const checks = await testBucketConnection(env);

        const ok = checks.put && checks.get && checks.head &&
          checks.delete && checks.cleanup;

        return json({ ok, checks }, ok ? 200 : 502);

      } catch (error) {
        console.error("Bucket.ru diagnostic failed:", error.message);

        return json({
          ok: false,
          error: error.message === "S3_CONFIGURATION_MISSING"
            ? "Bucket.ru configuration is incomplete"
            : "Bucket.ru connection test failed"
        }, 502);
      }
    }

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
