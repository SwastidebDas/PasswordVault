const http = require("http");
const fs = require("fs");
const path = require("path");
const {
  randomBytes,
  scrypt,
  createCipheriv,
  createDecipheriv
} = require("crypto");
const { promisify } = require("util");

const scryptAsync = promisify(scrypt);
const HOST = "127.0.0.1";
const PORT = 3000;
const HTML_PATH = path.join(__dirname, "public", "index.html");

const SCRYPT_OPTIONS = {
  N: 1 << 15,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(data));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => {
      body += chunk;
      if (body.length > 16 * 1024) {
        reject(new Error("Request too large."));
        req.destroy();
      }
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch {
        reject(new Error("Invalid JSON."));
      }
    });
    req.on("error", reject);
  });
}

function requireText(value, field) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${field} is required.`);
  }
  return value;
}

async function deriveKey(masterKey, salt) {
  return await scryptAsync(masterKey, salt, 32, SCRYPT_OPTIONS);
}

async function encryptPassword(password, masterKey) {
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = await deriveKey(masterKey, salt);

  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const ciphertext = Buffer.concat([
    cipher.update(password, "utf8"),
    cipher.final()
  ]);
  const tag = cipher.getAuthTag();

  return {
    version: 1,
    algorithm: "AES-256-GCM",
    kdf: "scrypt",
    scrypt: { N: SCRYPT_OPTIONS.N, r: SCRYPT_OPTIONS.r, p: SCRYPT_OPTIONS.p },
    salt: salt.toString("base64"),
    nonce: nonce.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    tag: tag.toString("base64")
  };
}

async function decryptPassword(record, masterKey) {
  if (!record || record.version !== 1 ||
      record.algorithm !== "AES-256-GCM" ||
      record.kdf !== "scrypt") {
    throw new Error("Unsupported or invalid encrypted record.");
  }

  // This app only accepts the KDF parameters it created.
  const params = record.scrypt;
  if (!params || params.N !== SCRYPT_OPTIONS.N ||
      params.r !== SCRYPT_OPTIONS.r || params.p !== SCRYPT_OPTIONS.p) {
    throw new Error("Unexpected key-derivation settings.");
  }

  const salt = Buffer.from(requireText(record.salt, "Salt"), "base64");
  const nonce = Buffer.from(requireText(record.nonce, "Nonce"), "base64");
  const ciphertext = Buffer.from(requireText(record.ciphertext, "Ciphertext"), "base64");
  const tag = Buffer.from(requireText(record.tag, "Authentication tag"), "base64");

  if (salt.length !== 16 || nonce.length !== 12 || tag.length !== 16) {
    throw new Error("Invalid encrypted record.");
  }

  const key = await deriveKey(masterKey, salt);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(tag);

  // GCM authentication is checked by final(). A wrong key or modified
  // record causes this to throw; plaintext must not be trusted before then.
  const plaintext = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final()
  ]);

  return plaintext.toString("utf8");
}

const server = http.createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    });
    fs.createReadStream(HTML_PATH).pipe(res);
    return;
  }

  if (req.method === "POST" && req.url === "/api/encrypt") {
    try {
      const body = await readJson(req);
      const password = requireText(body.password, "Password");
      const masterKey = requireText(body.masterKey, "Master key");
      const record = await encryptPassword(password, masterKey);
      sendJson(res, 200, { record });
    } catch (err) {
      sendJson(res, 400, { error: err.message || "Encryption failed." });
    }
    return;
  }

  if (req.method === "POST" && req.url === "/api/decrypt") {
    try {
      const body = await readJson(req);
      const masterKey = requireText(body.masterKey, "Master key");
      if (!body.record || typeof body.record !== "object") {
        throw new Error("Encrypted record is required.");
      }
      const password = await decryptPassword(body.record, masterKey);
      sendJson(res, 200, { password });
    } catch {
      // Avoid exposing cryptographic parsing details.
      sendJson(res, 400, {
        error: "Decryption failed. Check the master key and encrypted record."
      });
    }
    return;
  }

  sendJson(res, 404, { error: "Not found." });
});

server.listen(PORT, HOST, () => {
  console.log(`Password Vault running at http://${HOST}:${PORT}`);
  console.log("Keep this app local. Do not expose this server to your network.");
});
