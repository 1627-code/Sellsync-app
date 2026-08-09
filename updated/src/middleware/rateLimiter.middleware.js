/**
 * Simple in-memory rate limiter middleware.
 * Uses node-cache (already a dependency) to track request counts per key.
 * Protects auth endpoints like forgot-password and reset-password from abuse.
 */
import NodeCache from "node-cache";

const cache = new NodeCache({ stdTTL: 900, checkperiod: 300 });

const getClientIp = (req) => {
    return req.headers["x-forwarded-for"]
        ? String(req.headers["x-forwarded-for"]).split(",")[0].trim()
        : req.ip || "unknown";
};

/**
 * rateLimit - Express middleware factory.
 *
 * @param {Object}   options
 * @param {number}   options.windowMs      - Time window in milliseconds (default 15 min)
 * @param {number}   options.max           - Max allowed requests per window per key
 * @param {Function} [options.keyGenerator] - Optional fn(req) -> string key. Defaults to client IP.
 * @param {string}   [options.message]      - Message returned on 429
 */
export const rateLimit = ({
    windowMs = 15 * 60 * 1000,
    max = 10,
    keyGenerator,
    message = "Too many requests. Please try again later."
}) => {
    return (req, res, next) => {
        const key = keyGenerator ? keyGenerator(req) : getClientIp(req);
        const ttl = Math.max(1, Math.floor(windowMs / 1000));

        const entry = cache.get(key) || { count: 0 };
        entry.count += 1;
        cache.set(key, entry, ttl);

        if (entry.count > max) {
            return res.status(429).json({ ok: false, error: message });
        }
        next();
    };
};

export default rateLimit;
