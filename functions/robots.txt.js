export async function onRequestGet() {
  const body = "User-agent: *\nAllow: /\n\nSitemap: https://tienoidendi.pages.dev/sitemap.xml\n";
  return new Response(body, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=3600"
    }
  });
}
