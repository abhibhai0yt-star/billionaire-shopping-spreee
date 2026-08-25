// Secure Razorpay backend for Billionaire Shopping Spree
// Node.js 18+ (no Razorpay secret is ever sent to the browser)

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

loadDotEnv();

const PORT = Number(process.env.PORT || 3000);
const KEY_ID = process.env.RAZORPAY_KEY_ID;
const KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;

if (!KEY_ID || !KEY_SECRET) {
  console.error("Missing RAZORPAY_KEY_ID or RAZORPAY_KEY_SECRET");
  process.exit(1);
}

const PACKAGES = {
  starter:  { price: 49,   coins: 5000000 },
  pro:      { price: 159,  coins: 18000000 },
  premium:  { price: 499,  coins: 65000000 },
  elite:    { price: 999,  coins: 150000000 },
  ultimate: { price: 1999, coins: 350000000 }
};

// Process-local replay protection.
// For a multi-instance/fully production wallet, replace this with a database
// and persist order/payment records as recommended by Razorpay.
const processedPayments = new Set();

function loadDotEnv() {
  const file = path.join(__dirname, ".env");
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^['"]|['"]$/g, "");
  }
}

function send(res, status, data, headers={}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...headers
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    let size = 0;
    req.on("data", chunk => {
      size += chunk.length;
      if (size > 100000) {
        reject(new Error("Request too large"));
        req.destroy();
        return;
      }
      body += chunk;
    });
    req.on("end", () => {
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(new Error("Invalid JSON")); }
    });
    req.on("error", reject);
  });
}

function authHeader() {
  return "Basic " + Buffer.from(`${KEY_ID}:${KEY_SECRET}`).toString("base64");
}

async function razorpay(pathname, options={}) {
  const r = await fetch("https://api.razorpay.com" + pathname, {
    ...options,
    headers: {
      "Authorization": authHeader(),
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { error: text }; }
  if (!r.ok) throw new Error(data?.error?.description || data?.error?.message || "Razorpay API error");
  return data;
}

function safeEqualHex(a, b) {
  if (!/^[a-f0-9]{64}$/i.test(a) || !/^[a-f0-9]{64}$/i.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

async function createOrder(pkg) {
  const receipt = "bss_" + Date.now() + "_" + crypto.randomBytes(4).toString("hex");
  return razorpay("/v1/orders", {
    method: "POST",
    body: JSON.stringify({
      amount: pkg.price * 100,
      currency: "INR",
      receipt,
      notes: { product: "Billionaire Shopping Spree", coins: String(pkg.coins) }
    })
  });
}

async function verifyPayment(body) {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = body;
  if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
    throw new Error("Missing payment verification fields");
  }

  const order = await razorpay("/v1/orders/" + encodeURIComponent(razorpay_order_id), { method: "GET" });

  const expected = crypto
    .createHmac("sha256", KEY_SECRET)
    .update(order.id + "|" + razorpay_payment_id)
    .digest("hex");

  if (!safeEqualHex(expected, razorpay_signature)) {
    throw new Error("Invalid payment signature");
  }

  if (order.currency !== "INR" || !Number.isInteger(order.amount)) {
    throw new Error("Invalid Razorpay order");
  }

  const matchedPackage = Object.values(PACKAGES).find(
    p => p.price * 100 === order.amount
  );
  if (!matchedPackage) throw new Error("Order amount is not a valid package");

  const payments = await razorpay(
    "/v1/orders/" + encodeURIComponent(order.id) + "/payments",
    { method: "GET" }
  );

  const payment = (payments.items || []).find(p => p.id === razorpay_payment_id);
  if (!payment) throw new Error("Payment not found for this order");

  if (payment.order_id !== order.id) throw new Error("Payment/order mismatch");
  if (payment.amount !== order.amount || payment.currency !== "INR") {
    throw new Error("Payment amount mismatch");
  }
  if (payment.status !== "captured" && payment.captured !== true) {
    throw new Error("Payment is not captured yet");
  }

  if (processedPayments.has(razorpay_payment_id)) {
    return { verified: true, duplicate: true, coins: 0, paymentId: razorpay_payment_id };
  }

  processedPayments.add(razorpay_payment_id);
  return {
    verified: true,
    duplicate: false,
    coins: matchedPackage.coins,
    paymentId: razorpay_payment_id
  };
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/api/health") {
      return send(res, 200, { ok: true });
    }

    if (req.method === "GET" && req.url === "/api/config") {
      return send(res, 200, { keyId: KEY_ID });
    }

    if (req.method === "POST" && req.url === "/api/create-order") {
      const body = await readBody(req);
      const pkg = PACKAGES[body.packageId];
      if (!pkg) return send(res, 400, { error: "Invalid package" });

      const order = await createOrder(pkg);
      return send(res, 200, {
        keyId: KEY_ID,
        orderId: order.id,
        amount: order.amount,
        currency: order.currency
      });
    }

    if (req.method === "POST" && req.url === "/api/verify-payment") {
      const body = await readBody(req);
      const result = await verifyPayment(body);
      return send(res, 200, result);
    }

    if (req.method === "GET") {
      let requested = req.url.split("?")[0];
      if (requested === "/") requested = "/index.html";
      const file = path.normalize(path.join(__dirname, requested));
      if (!file.startsWith(__dirname)) return send(res, 403, { error: "Forbidden" });

      if (fs.existsSync(file) && fs.statSync(file).isFile()) {
        const ext = path.extname(file);
        const types = {
          ".html":"text/html; charset=utf-8",
          ".js":"text/javascript; charset=utf-8",
          ".css":"text/css; charset=utf-8",
          ".json":"application/json; charset=utf-8"
        };
        res.writeHead(200, {
          "Content-Type": types[ext] || "application/octet-stream",
          "X-Content-Type-Options": "nosniff"
        });
        return fs.createReadStream(file).pipe(res);
      }
    }

    send(res, 404, { error: "Not found" });
  } catch (err) {
    console.error(err);
    send(res, 500, { error: err.message || "Server error" });
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Billionaire Shopping Spree running on port ${PORT}`);
});
