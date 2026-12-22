const CHANNEL = "@surxon_voha_app";
const BOT_USERNAME = "SurxonVoha_rasmiy_bot";
const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};

type TelegramUser = { id: number; first_name?: string };
type TelegramMessage = {
  chat: { id: number };
  from?: TelegramUser;
  text?: string;
};
type TelegramUpdate = {
  message?: TelegramMessage;
  callback_query?: {
    id: string;
    from: TelegramUser;
    data?: string;
    message?: TelegramMessage;
  };
};

const response = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });

const requiredEnv = (name: string) => {
  const value = Deno.env.get(name);
  if (!value) throw new Error(`Missing server configuration: ${name}`);
  return value;
};

const sha256 = async (value: string) => {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(bytes)].map(byte => byte.toString(16).padStart(2, "0")).join("");
};

const verificationAttempts = new Map<string, { startedAt: number; count: number }>();
const allowOtpAttempt = (request: Request) => {
  const address = request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-forwarded-for")?.split(",").at(-1)?.trim() ||
    "unknown";
  const now = Date.now();
  const current = verificationAttempts.get(address);
  if (!current || now - current.startedAt >= 60_000) {
    verificationAttempts.set(address, { startedAt: now, count: 1 });
    return true;
  }
  if (current.count >= 10) return false;
  current.count += 1;
  return true;
};

const supabaseRequest = async (url: string, serviceKey: string, path: string, init: RequestInit = {}) => {
  const returnMinimal = new Headers(init.headers).get("Prefer") === "return=minimal";
  const result = await fetch(`${url}/rest/v1/${path}`, {
    ...init,
    headers: {
      apikey: serviceKey,
      Authorization: `Bearer ${serviceKey}`,
      "Content-Type": "application/json",
      Prefer: "return=representation",
      ...init.headers
    }
  });
  if (!result.ok) throw new Error(`Supabase request failed (${result.status}).`);
  return result.status === 204 || returnMinimal ? null : result.json();
};

const verifyOtp = async (request: Request, body: { code?: string }) => {
  if (!/^[0-9]{5}$/.test(String(body.code || ""))) {
    return response({ error: "5 xonali kodni kiriting." }, 400);
  }
  if (!allowOtpAttempt(request)) return response({ error: "Juda ko'p urinish. Bir daqiqadan so'ng qayta urinib ko'ring." }, 429);

  const url = requiredEnv("SUPABASE_URL");
  const serviceKey = requiredEnv("SUPABASE_SERVICE_ROLE_KEY");
  const codeHash = await sha256(`${serviceKey}:${body.code!}`);
  const now = new Date().toISOString();
  const query = new URLSearchParams({
    select: "id,telegram_id",
    code_hash: `eq.${codeHash}`,
    consumed_at: "is.null",
    expires_at: `gt.${now}`,
    order: "created_at.desc",
    limit: "1"
  });
  const rows = await supabaseRequest(url, serviceKey, `telegram_otp_codes?${query}`);
  if (!Array.isArray(rows) || !rows.length) {
    return response({ error: "Kod noto'g'ri, ishlatilgan yoki muddati tugagan." }, 401);
  }

  const consumed = await supabaseRequest(
    url,
    serviceKey,
    `telegram_otp_codes?id=eq.${encodeURIComponent(rows[0].id)}&consumed_at=is.null&expires_at=gt.${encodeURIComponent(now)}`,
    { method: "PATCH", body: JSON.stringify({ consumed_at: now }) }
  );
  if (!Array.isArray(consumed) || !consumed.length) {
    return response({ error: "Kod allaqachon ishlatilgan yoki muddati tugagan." }, 401);
  }
  return response({ ok: true, telegram_id: rows[0].telegram_id });
};

Deno.serve(async request => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return response({ error: "Method not allowed." }, 405);

  try {
    const body = await request.json();
    if (body?.action === "verify_otp") return await verifyOtp(request, body);

    const webhookSecret = requiredEnv("TELEGRAM_WEBHOOK_SECRET");
    if (request.headers.get("x-telegram-bot-api-secret-token") !== webhookSecret) {
      return response({ error: "Unauthorized webhook request." }, 401);
    }

    const botToken = requiredEnv("TELEGRAM_BOT_TOKEN");
    const supabaseUrl = requiredEnv("SUPABASE_URL");
    const serviceKey = requiredEnv("SUPABASE_SERVICE_ROLE_KEY");
    const appUrl = new URL(requiredEnv("APP_URL"));
    if (appUrl.protocol !== "https:") throw new Error("APP_URL must use HTTPS.");

    const telegram = async (method: string, payload: Record<string, unknown>) => {
      const result = await fetch(`https://api.telegram.org/bot${botToken}/${method}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await result.json();
      if (!result.ok || !data.ok) throw new Error(`Telegram API ${method} failed.`);
      return data.result;
    };
    const appButton = { text: "📱 Ilovani ochish", web_app: { url: appUrl.toString() } };
    const appKeyboard = { inline_keyboard: [[appButton]] };
    const joinKeyboard = {
      inline_keyboard: [
        [{ text: "📢 Kanalga obuna bo'lish", url: "https://t.me/surxon_voha_app" }],
        [{ text: "✅ Obunani tekshirish", callback_data: "check_subscription" }],
        [appButton]
      ]
    };
    const sendMessage = (chatId: number, text: string, replyMarkup = appKeyboard) =>
      telegram("sendMessage", { chat_id: chatId, text, reply_markup: replyMarkup });
    const isSubscribed = async (userId: number) => {
      const member = await telegram("getChatMember", { chat_id: CHANNEL, user_id: userId });
      return ["creator", "administrator", "member"].includes(member.status) ||
        (member.status === "restricted" && member.is_member === true);
    };
    const sendOtp = async (chatId: number, userId: number) => {
      const random = new Uint32Array(1);
      const limit = Math.floor(4294967296 / 90000) * 90000;
      do { crypto.getRandomValues(random); } while (random[0] >= limit);
      const code = String(10000 + random[0] % 90000);
      const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
      await supabaseRequest(supabaseUrl, serviceKey, "telegram_otp_codes", {
        method: "POST",
        body: JSON.stringify({
          telegram_id: String(userId),
          code_hash: await sha256(`${serviceKey}:${code}`),
          expires_at: expiresAt
        }),
        headers: { Prefer: "return=minimal" }
      });
      await sendMessage(chatId, `✅ SURXON VOHA tasdiqlash kodingiz: ${code}\nKod 10 daqiqa amal qiladi. Uni ilovadagi Telegram kirish bo'limiga kiriting.`);
    };
    const promptForSubscription = (chatId: number) =>
      sendMessage(chatId, "Davom etish uchun avval @surxon_voha_app kanaliga obuna bo'ling, so'ng obunani tekshiring.", joinKeyboard);
    const answerQuestion = (text: string) => {
      const query = text.toLocaleLowerCase();
      const topics: [RegExp, string][] = [
        [/to'yxona|to.yxona|nikoh|banket/, "Surxondaryodagi to'yxonalarni ilovaning «To'yxonalar» bo'limida topasiz. Tuman, sana va mehmonlar sonini yozsangiz, mos joyni tanlashga yordam beraman."],
        [/dorixona|apteka|dori|24.?7/, "24/7 dorixona va dori xizmatlari haqidagi e'lonlarni ilovaning «Dorixona» bo'limidan tekshiring. Kerakli dori va tuman nomini yuboring."],
        [/avto|mashina|usta|shina|ta'mir|remont|moy/, "Avto ustalar, ehtiyot qismlar va boshqa xizmatlarni ilovaning «Avto xizmatlar» bo'limidan qidiring. Qaysi tuman va xizmat kerakligini yozing."],
        [/do'kon|dokon|shop|bozor|kiyim|mahsulot/, "Mahalliy do'konlar va mahsulotlar ilovaning «Market & Xizmatlar» bo'limida. Tuman va qidirayotgan mahsulotingizni yozing."]
      ];
      const match = topics.find(([pattern]) => pattern.test(query));
      return `Assalomu alaykum! Men Turg'unoy AI (Avto AI)man. ${match ? match[1] : "Surxondaryodagi to'yxonalar, 24/7 dorixonalar, avto xizmatlar va do'konlar bo'yicha yordam beraman. Qaysi tuman va xizmat kerak?"}`;
    };

    const update = body as TelegramUpdate;
    const callback = update.callback_query;
    if (callback?.data === "check_subscription" && callback.message) {
      await telegram("answerCallbackQuery", { callback_query_id: callback.id });
      if (await isSubscribed(callback.from.id)) {
        await sendOtp(callback.message.chat.id, callback.from.id);
      } else {
        await promptForSubscription(callback.message.chat.id);
      }
      return response({ ok: true });
    }

    const message = update.message;
    if (!message?.from || !message.text?.trim()) return response({ ok: true });
    if (!(await isSubscribed(message.from.id))) {
      await promptForSubscription(message.chat.id);
      return response({ ok: true });
    }

    const text = message.text.trim();
    if (/^\/start(?:@\w+)?(?:\s|$)/i.test(text) || /^(kod|code|otp)\b/i.test(text)) {
      await sendOtp(message.chat.id, message.from.id);
    } else {
      await sendMessage(message.chat.id, answerQuestion(text));
    }
    return response({ ok: true, bot: BOT_USERNAME });
  } catch (error) {
    console.error("Telegram bot request failed:", error);
    return response({ error: error instanceof Error ? error.message : "Server error." }, 500);
  }
});
