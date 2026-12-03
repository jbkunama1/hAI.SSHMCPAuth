// auth/start.js
// Container entry point: starts the auth proxy (+ admin server) and, when
// configured, the Telegram admin bot inside the same process.
require("./auth-proxy.js");
require("./telegram-bot.js").startFromEnv();
