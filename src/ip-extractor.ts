export type IpSource =
  | "socket"
  | "cloudflare"
  | "vercel"
  | "fly"
  | { header: string }
  | { trustedProxies: number };

const NAMED_HEADERS = {
  cloudflare: "cf-connecting-ip",
  vercel: "x-real-ip",
  fly: "fly-client-ip",
} as const;

/**
 * Extracts the client IP from a request. The source is chosen by the
 * integrator, because only they know which proxy header a visitor cannot
 * forge. The default is the TCP peer address.
 */
export class IPExtractor {
  /**
   * @param request - Express/Next.js request object or similar
   * @param ipSource - where the address comes from (default "socket")
   * @returns IP address or undefined
   */
  static extract(
    request: any,
    ipSource: IpSource = "socket",
  ): string | undefined {
    if (!request) return undefined;

    if (ipSource === "socket") return this.getDirectIP(request);

    if (typeof ipSource === "string") {
      return this.fromHeader(request, NAMED_HEADERS[ipSource]);
    }

    if ("header" in ipSource) {
      return this.fromHeader(request, ipSource.header.toLowerCase());
    }

    return this.fromTrustedProxies(request, ipSource.trustedProxies);
  }

  private static fromHeader(request: any, name: string): string | undefined {
    const value = this.getHeader(request, name)?.trim();
    return value && this.isValidIP(value) ? value : undefined;
  }

  /**
   * Walks X-Forwarded-For from the right. Each trusted proxy appends the
   * address it saw, so the entry just left of the trusted hops is the
   * client. Entries further left are attacker-controlled and never read.
   */
  private static fromTrustedProxies(
    request: any,
    trustedProxies: number,
  ): string | undefined {
    const header = this.getHeader(request, "x-forwarded-for");
    if (!header || !Number.isInteger(trustedProxies) || trustedProxies < 1) {
      return undefined;
    }
    const chain = header.split(",").map((ip) => ip.trim());
    const ip = chain[chain.length - trustedProxies];
    return ip && this.isValidIP(ip) ? ip : undefined;
  }

  /**
   * Validate IPv4 or IPv6 address format
   */
  private static isValidIP(ip: string): boolean {
    // IPv4 validation
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (ipv4Regex.test(ip)) {
      const parts = ip.split(".");
      return parts.every((part) => {
        const num = parseInt(part, 10);
        return num >= 0 && num <= 255;
      });
    }

    // IPv6 validation (simplified)
    const ipv6Regex = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
    return ipv6Regex.test(ip);
  }

  /**
   * Get header value from request (handles Express, Next.js, etc.)
   */
  private static getHeader(request: any, name: string): string | undefined {
    // Fetch API (Next.js, Auth.js, Hono): req.headers.get(). Checked first,
    // since Headers also passes the Express check below.
    if (request?.headers?.get) {
      return request.headers.get(name) || undefined;
    }

    // Express: req.headers (object with lowercase keys)
    if (request?.headers) {
      const lowerName = name.toLowerCase();
      const value = request.headers[lowerName] || request.headers[name];
      return typeof value === "string" ? value : value?.[0];
    }

    return undefined;
  }

  /**
   * Get direct connection IP from request
   */
  private static getDirectIP(request: any): string | undefined {
    // Express: req.ip (trust proxy setting)
    if (request?.ip) return request.ip;

    // Express: req.socket.remoteAddress
    if (request?.socket?.remoteAddress) return request.socket.remoteAddress;

    // Express: req.connection.remoteAddress (deprecated but still used)
    if (request?.connection?.remoteAddress)
      return request.connection.remoteAddress;

    // Next.js: req.ip
    if (request?.ip) return request.ip;

    return undefined;
  }
}
