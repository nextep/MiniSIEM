/**
 * MiniSIEM — Express Helper
 *
 * Optional middleware and utilities for Express-based applications.
 * Import from "minisiem/express" or from the main package.
 *
 * This makes it trivially easy to add MiniSIEM to any Express app:
 *
 * ```ts
 * import { MiniSIEM } from "minisiem";
 * import { miniSIEMMiddleware } from "minisiem/express";
 *
 * const siem = MiniSIEM.init({ ... });
 * app.use(miniSIEMMiddleware(siem));
 *
 * // Now in any route handler:
 * app.post("/login", (req, res) => {
 *   if (!valid) {
 *     req.siem.alert("audit.login_failure", { blocked: false });
 *   }
 * });
 * ```
 */
import type { Request, Response, NextFunction } from "express";
import type { EventContext } from "../core/events.js";
import type { MiniSIEM } from "../index.js";
/**
 * Extract a MiniSIEM EventContext from an Express Request.
 *
 * Handles:
 * - X-Forwarded-For header for proxy-aware IP extraction
 * - Request body serialization for evidence capture
 * - Query parameter serialization
 * - User ID extraction from common auth patterns
 *
 * @param req - Express Request object
 * @returns EventContext ready for use with siem.alert() / siem.audit()
 */
export declare function fromRequest(req: Request): EventContext;
/**
 * Augment Express Request with MiniSIEM helpers.
 */
declare global {
    namespace Express {
        interface Request {
            siem: {
                /** Fire a security alert event with auto-captured request context */
                alert: (eventType: string, options?: import("../core/events.js").EventOptions) => Promise<void>;
                /** Fire an audit event with auto-captured request context */
                audit: (eventType: string, options?: import("../core/events.js").EventOptions) => Promise<void>;
                /** The extracted request context */
                context: EventContext;
            };
        }
    }
}
/**
 * Express middleware that attaches MiniSIEM to every request.
 *
 * After adding this middleware, every route handler gets:
 * - `req.siem.alert(eventType, options)` — fire a security event
 * - `req.siem.audit(eventType, options)` — fire an audit event
 * - `req.siem.context` — the auto-extracted request context
 *
 * @param siem - Initialized MiniSIEM instance
 * @returns Express middleware function
 *
 * @example
 * ```ts
 * const siem = MiniSIEM.init({ ... });
 * app.use(miniSIEMMiddleware(siem));
 * ```
 */
export declare function miniSIEMMiddleware(siem: MiniSIEM): (req: Request, _res: Response, next: NextFunction) => void;
//# sourceMappingURL=express.d.ts.map