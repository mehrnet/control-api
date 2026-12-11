// PadidVPN edge worker: proxy the public API and payment hooks to the origin.
var originBase = "https://origin-vpn-api.padid.net";

addEventListener("fetch", function (event) {
  event.respondWith(handle(event.request));
});

async function handle(request) {
  try {
    var url = new URL(request.url);
    if (!url.pathname.startsWith("/api/") && !url.pathname.startsWith("/hooks/")) {
      return new Response(null, { status: 404 });
    }
    var key = typeof PADID_VPN_ORIGIN_KEY === "undefined" ? "" : PADID_VPN_ORIGIN_KEY;
    if (!key) {
      return new Response("origin key missing", { status: 503 });
    }
    var target = originBase + url.pathname + url.search;
    var headers = new Headers(request.headers);
    headers.delete("host");
    headers.delete("content-length");
    headers.set("X-Padid-VPN-Origin-Key", key);
    var init = {
      method: request.method,
      headers: headers,
      redirect: "manual",
      cache: "no-store",
    };
    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = await request.arrayBuffer();
    }
    return await fetch(target, init);
  } catch (err) {
    return new Response(null, { status: 502 });
  }
}
