class AppError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const bad = (msg, details) => new AppError(400, "BAD_REQUEST", msg, details);
const unauthorized = (msg) => new AppError(401, "UNAUTHORIZED", msg);
const forbidden = (msg, details) => new AppError(403, "FORBIDDEN", msg, details);
const notFound = (msg) => new AppError(404, "NOT_FOUND", msg);

module.exports = { AppError, bad, unauthorized, forbidden, notFound };
