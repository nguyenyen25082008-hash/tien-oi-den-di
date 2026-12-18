function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

export async function onRequestGet({ env }) {
  try {
    const row = await env.DB.prepare("SELECT data FROM site_data WHERE id = ?").bind('main').first();
    let stories = [];
    if (row?.data) {
      const parsed = JSON.parse(row.data);
      if (Array.isArray(parsed)) stories = parsed;
    }
    return json({ stories });
  } catch (error) {
    return json({ error: 'Không thể đọc dữ liệu truyện.' }, 500);
  }
}

export async function onRequestPut({ request, env }) {
  const expected = env.ADMIN_TOKEN;
  const authorization = request.headers.get('Authorization') || '';
  if (!expected || authorization !== `Bearer ${expected}`) {
    return json({ ok: false, error: 'Unauthorized' }, 401);
  }

  try {
    const body = await request.json();
    if (!body || !Array.isArray(body.stories)) {
      return json({ ok: false, error: 'Dữ liệu không hợp lệ.' }, 400);
    }
    const serialized = JSON.stringify(body.stories);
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
  const expected = env.ADMIN_TOKEN;
  const authorization = request.headers.get('Authorization') || '';
  if (!expected || authorization !== `Bearer ${expected}`) {
    return json({ ok: false, error: 'Unauthorized' }, 401);
  }
  return json({ ok: true });
}
