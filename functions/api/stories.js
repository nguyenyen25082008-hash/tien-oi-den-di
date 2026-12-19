function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

export async function onRequestGet({ request, env }) {
  try {
    const row = await env.DB.prepare("SELECT data FROM site_data WHERE id = ?").bind('main').first();
    let stories = [], drafts = {};
    if (row?.data) {
      const parsed = JSON.parse(row.data);
      if (Array.isArray(parsed)) stories = parsed;
      else if (parsed && Array.isArray(parsed.stories)) {
        stories = parsed.stories;
        drafts = parsed.drafts && typeof parsed.drafts === 'object' ? parsed.drafts : {};
      }
    }
    const admin = await isAdminAuthorization(request, env);
    return json(admin
      ? { stories, drafts }
      : { stories: stories.filter(story => story && story.published !== false).map(story => ({ ...story, chapters: Array.isArray(story.chapters) ? story.chapters.map(chapter => chapter && chapter.hidden ? { hidden: true } : chapter) : [] })) });
  } catch (error) {
    return json({ error: 'Không thể đọc dữ liệu truyện.' }, 500);
  }
}

async function isAdminAuthorization(request,env) {
  const authorization=request.headers.get('Authorization')||'';
  const token=authorization.replace(/^Bearer\s+/i,'').trim();
  if(!token)return false;
  const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token));
  const hash=Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
  const row=await env.DB.prepare("SELECT 1 AS ok FROM admin_sessions WHERE token_hash=? AND expires_at>?").bind(hash,Math.floor(Date.now()/1000)).first();
  return !!row;
}
export async function onRequestPut({ request, env }) {
  if (!(await isAdminAuthorization(request,env))) return json({ ok: false, error: 'Unauthorized' }, 401);

  try {
    const body = await request.json();
    if (!body || !Array.isArray(body.stories)) {
      return json({ ok: false, error: 'Dữ liệu không hợp lệ.' }, 400);
    }
    const safeDrafts = body.drafts && typeof body.drafts === 'object' && !Array.isArray(body.drafts) ? body.drafts : {};
    const serialized = JSON.stringify({ stories: body.stories, drafts: safeDrafts });
    if (serialized.length > 1_700_000) {
      return json({ ok: false, error: 'Dữ liệu quá lớn. Hãy giảm dung lượng ảnh bìa hoặc ảnh mật khẩu.' }, 413);
    }
    await env.DB.prepare(
      "INSERT INTO site_data (id, data, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = CURRENT_TIMESTAMP"
    ).bind('main', serialized).run();
    return json({ ok: true });
  } catch (error) {
    return json({ ok: false, error: 'Không thể lưu dữ liệu lên cơ sở dữ liệu.' }, 500);
  }
}

export async function onRequestPost({ request, env }) {
  if (!(await isAdminAuthorization(request,env))) return json({ ok: false, error: 'Unauthorized' }, 401);
  return json({ ok: true });
}
