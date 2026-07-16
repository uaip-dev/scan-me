import tls from "node:tls";

// Inspect the TLS certificate and negotiated protocol for an https host.
export function inspectTls(hostname, port = 443, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, servername: hostname, port, rejectUnauthorized: false, timeout: timeoutMs },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        let daysRemaining = null;
        if (cert && cert.valid_to) {
          const expiry = new Date(cert.valid_to).getTime();
          daysRemaining = Math.round((expiry - Date.now()) / 86400000);
        }
        const weakProtocol = protocol && /TLSv1(\.0|\.1)?$/.test(protocol) && protocol !== "TLSv1.2" && protocol !== "TLSv1.3";
        resolve({
          supported: true,
          protocol,
          weakProtocol: !!weakProtocol,
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
          issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
          subject: cert?.subject?.CN || null,
          validFrom: cert?.valid_from || null,
          validTo: cert?.valid_to || null,
          daysRemaining,
          expired: daysRemaining !== null && daysRemaining < 0,
        });
        socket.end();
      }
    );
    socket.on("error", (err) => resolve({ supported: false, error: String(err.message || err) }));
    socket.on("timeout", () => {
      socket.destroy();
      resolve({ supported: false, error: "TLS connection timed out." });
    });
  });
}
