// 구형 Node.js 발행기 재현. 개인 키를 내보내지 않고 원문 바이트에 서명한다.
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const [report, out] = process.argv.slice(2);
if (process.argv.length !== 4) throw Error("Usage: node legacy.cjs REPORT NEW_DIR");
const size = fs.statSync(report).size;
if (size < 1 || size > 4194304) throw Error("Expected 1 byte to 4 MiB");
const bytes = fs.readFileSync(report);
const {privateKey, publicKey} = crypto.generateKeyPairSync("rsa", {modulusLength: 3072});
const signature = crypto.sign("sha256", bytes, {
  key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32
});
fs.mkdirSync(path.dirname(path.resolve(out)), {recursive: true});
fs.mkdirSync(out);  // 이미 발행한 자료는 교체하지 않는다.
fs.writeFileSync(path.join(out, "rsa.pem"), publicKey.export({type: "spki", format: "pem"}), {flag: "wx"});
fs.writeFileSync(path.join(out, "legacy.sig"), signature, {flag: "wx"});
console.log("PASS node:crypto RSA-PSS-3072", crypto.createHash("sha256").update(bytes).digest("hex"));
