// Deliberately vulnerable JS fixture (SAFE — fake data only)
const fs = require("fs");

function readUserFile(req) {
  return fs.readFile(req.params.file);
}

function dynamicEval(expr) {
  return eval(expr);
}

// Safe comment: danger_accept_invalid_certs(true) should NOT trigger
const tlsOptions = { rejectUnauthorized: false };
