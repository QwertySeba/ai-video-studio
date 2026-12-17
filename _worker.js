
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
  const bytes = typeof value === "string"
    ? encoder.encode(value)
    : value;

  return toHex(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))
  );
}

async function s3Request(env, method, key, body = "") {
  const endpoint = String(
    env.BUCKET_S3_ENDPOINT || ""
  ).replace(/\/+$/, "");

  const accessKey = env.BUCKET_S3_ACCESS_KEY;
  const secretKey = env.BUCKET_S3_SECRET_KEY;
  const bucket = env.BUCKET_S3_BUCKET;
  const region = env.BUCKET_S3_REGION;

  if (!endpoint || !accessKey || !secretKey || !bucket || !region) {
    throw new Error("S3_CONFIGURATION_MISSING");
  }

  const endpointUrl = new URL(endpoint);

  if (endpointUrl.protocol !== "https:") {
    throw new Error("S3_ENDPOINT_MUST_USE_HTTPS");
  }

  const canonicalUri =
    "/" + s3EncodePath(bucket) + "/" + s3EncodePath(key);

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

  const canonicalRequestHash = await sha256Hex(canonicalRequest);

  const scope =
    dateStamp + "/" + region + "/s3/aws4_request";

  const stringToSign =
    "AWS4-HMAC-SHA256\n" +
    amzDate + "\n" +
    scope + "\n" +
    canonicalRequestHash;

  // Диагностика не содержит секретного ключа или готовой подписи.
  const signingDiagnostics = {
    method,
    endpoint_host: host,
    canonical_uri: canonicalUri,
    region,
    service: "s3",
    date: amzDate,
    credential_scope: scope,
    payload_sha256: payloadHash,
    signed_headers: signedHeaders,
    canonical_headers: canonicalHeaders,
    canonical_request: canonicalRequest,
    canonical_request_sha256: canonicalRequestHash,
    string_to_sign: stringToSign,
    string_to_sign_sha256: await sha256Hex(stringToSign)
  };

  const kDate = await hmac("AWS4" + secretKey, dateStamp);
  const kRegion = await hmac(kDate, region);
  const kService = await hmac(kRegion, "s3");
  const kSigning = await hmac(kService, "aws4_request");

  const signature = toHex(
    await hmac(kSigning, stringToSign)
  );

  const authorization =
    "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope +
    ", SignedHeaders=" + signedHeaders +
    ", Signature=" + signature;

  try {
    const response = await fetch(url, {
      method,
      headers: {
        "Authorization": authorization,
        "x-amz-content-sha256": payloadHash,
        "x-amz-date": amzDate
      },
      body: method === "PUT" ? body : undefined,
      redirect: "manual"
    });

    return {
      response,
      signing: signingDiagnostics
    };

  } catch (error) {
    console.error("S3 network error:", {
      method,
      message: String(error?.message || error)
    });

    throw new Error(
      "S3_NETWORK_ERROR: " +
      String(error?.message || error).slice(0, 300)
    );
  }
}

// --------------------
// Подробная диагностика S3
// --------------------

function decodeXml(value) {
  return String(value || "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

async function getS3ResponseDetails(response) {
  let body = "";

  try {
    body = await response.text();
  } catch {
    body = "Could not read response body";
  }

  const extract = tag => {
    const match = body.match(
      new RegExp("<" + tag + ">([\\s\\S]*?)</" + tag + ">")
    );

    return match
      ? decodeXml(match[1]).slice(0, 300)
      : null;
  };

  return {
    http_status: response.status,
    status_text: response.statusText || "",
    code: extract("Code"),
    message: extract("Message"),
    request_id: extract("RequestId"),
    response_body: body.slice(0, 1200)
  };
}

async function runS3Check(env, method, key, body = "") {
  try {
    const result = await s3Request(env, method, key, body);
    const response = result.response;

    const details = response.ok
      ? {
          http_status: response.status,
          success: true
        }
      : await getS3ResponseDetails(response);

    return {
      success: response.ok,
      ...details,
      signing: result.signing
    };

  } catch (error) {
    return {
      success: false,
      error: String(error?.message || error).slice(0, 500)
    };
  }
}

async function testBucketConnection(env) {
  const key =
    "diagnostics/connection-test-" +
    crypto.randomUUID() +
    ".txt";

  const content = "AI Video Studio Bucket.ru connection test";

  const result = {
    configuration: {
      endpoint: env.BUCKET_S3_ENDPOINT ? "configured" : "missing",
      bucket: env.BUCKET_S3_BUCKET ? "configured" : "missing",
      region: env.BUCKET_S3_REGION ? "configured" : "missing",
      access_key: env.BUCKET_S3_ACCESS_KEY ? "configured" : "missing",
      secret_key: env.BUCKET_S3_SECRET_KEY ? "configured" : "missing"
    },
    put: null,
    get: null,
    head: null,
    delete: null,
    cleanup: null
  };

  if (
    !env.BUCKET_S3_ENDPOINT ||
    !env.BUCKET_S3_BUCKET ||
    !env.BUCKET_S3_REGION ||
    !env.BUCKET_S3_ACCESS_KEY ||
    !env.BUCKET_S3_SECRET_KEY
  ) {
    result.error = "S3_CONFIGURATION_MISSING";
    return result;
  }

  let objectMayExist = false;

  try {
    result.put = await runS3Check(
      env,
      "PUT",
      key,
      content
    );

    objectMayExist = result.put.success;

    if (!result.put.success) {
      return result;
    }

    try {
      const getResult = await s3Request(env, "GET", key);
      const response = getResult.response;

      if (response.ok) {
        const downloaded = await response.text();

        result.get = {
          success: downloaded === content,
          http_status: response.status,
          content_matches: downloaded === content,
          signing: getResult.signing
        };
      } else {
        result.get = await getS3ResponseDetails(response);
        result.get.success = false;
        result.get.signing = getResult.signing;
      }

    } catch (error) {
      result.get = {
        success: false,
        error: String(error?.message || error).slice(0, 500)
      };
    }

    result.head = await runS3Check(env, "HEAD", key);

    result.delete = await runS3Check(env, "DELETE", key);

    if (result.delete.success) {
      objectMayExist = false;

      const afterDelete = await runS3Check(env, "HEAD", key);

      result.cleanup = {
        success: afterDelete.http_status === 404,
        verification: afterDelete
      };
    }

  } finally {
    if (objectMayExist) {
      result.cleanup = await runS3Check(
        env,
        "DELETE",
        key
      );
    }
  }

  return result;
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
        return json({
          error: "Telegram authentication is not configured"
        }, 503);
      }

      const initData = request.headers.get(
        "X-Telegram-Init-Data"
      );

      if (!initData || initData.length > 10000) {
        return json({
          error: "Telegram authentication required"
        }, 401);
      }

      const verified = await verifyTelegram(
        initData,
        env.BOT_TOKEN
      );

      if (!verified.user) {
        return json({
          error: "Telegram authentication failed"
        }, 401);
      }

      if (String(verified.user.id) !== "8042163572") {
        return json({ error: "Forbidden" }, 403);
      }

      try {
        const checks = await testBucketConnection(env);

        const ok =
          checks.put?.success &&
          checks.get?.success &&
          checks.head?.success &&
          checks.delete?.success &&
          checks.cleanup?.success;

        console.log("Bucket.ru diagnostic result:", checks);

        return json({
          ok: Boolean(ok),
          checks
        }, ok ? 200 : 502);

      } catch (error) {
        console.error("Bucket.ru diagnostic failed:", error);

        return json({
          ok: false,
          error: String(error?.message || error).slice(0, 500)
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
