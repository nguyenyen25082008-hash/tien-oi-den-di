function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}
const enc = new TextEncoder();
const hex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}
async function digest(value) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(value)));
}
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, key, 256);
  return hex(bits);
}
async function schema(db) {
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS reader_users (id TEXT PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE, email TEXT, display_name TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"),
    db.prepare("CREATE TABLE IF NOT EXISTS admin_users (id TEXT PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE, email TEXT, display_name TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, profile_image TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"),
    db.prepare("CREATE TABLE IF NOT EXISTS admin_sessions (token_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"),
    db.prepare("CREATE TABLE IF NOT EXISTS site_notifications (id TEXT PRIMARY KEY, recipient_id TEXT NOT NULL, actor_id TEXT NOT NULL, kind TEXT NOT NULL, story_id TEXT NOT NULL, chapter_index INTEGER, target_id TEXT, message TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"),
    db.prepare("CREATE TABLE IF NOT EXISTS chapter_likes (user_id TEXT NOT NULL, story_id TEXT NOT NULL, chapter_index INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id,story_id,chapter_index))"),
    db.prepare("CREATE TABLE IF NOT EXISTS chapter_favorites (user_id TEXT NOT NULL, story_id TEXT NOT NULL, chapter_index INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id,story_id,chapter_index))"),
    db.prepare("CREATE TABLE IF NOT EXISTS chapter_ratings (user_id TEXT NOT NULL, story_id TEXT NOT NULL, chapter_index INTEGER NOT NULL, rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id,story_id,chapter_index))"),
    db.prepare("CREATE TABLE IF NOT EXISTS reader_sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"),
    db.prepare("CREATE TABLE IF NOT EXISTS reader_favorites (user_id TEXT NOT NULL, story_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id, story_id))"),
    db.prepare("CREATE TABLE IF NOT EXISTS reader_votes (user_id TEXT NOT NULL, story_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id, story_id))"),
    db.prepare("CREATE TABLE IF NOT EXISTS reader_comments (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, story_id TEXT NOT NULL, body TEXT NOT NULL, reply_to TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"),
    db.prepare("CREATE TABLE IF NOT EXISTS reader_comment_likes (user_id TEXT NOT NULL, comment_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id,comment_id))"),
    db.prepare("CREATE TABLE IF NOT EXISTS reader_ratings (user_id TEXT NOT NULL, story_id TEXT NOT NULL, rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(user_id,story_id))"),
    db.prepare("CREATE TABLE IF NOT EXISTS reader_history (user_id TEXT NOT NULL, story_id TEXT NOT NULL, chapter_index INTEGER NOT NULL, read_at INTEGER NOT NULL, PRIMARY KEY(user_id, story_id, chapter_index))")
  ]);
  try { await db.prepare("ALTER TABLE reader_comments ADD COLUMN reply_to TEXT").run(); } catch (e) {}
  try { await db.prepare("ALTER TABLE reader_comments ADD COLUMN chapter_index INTEGER").run(); } catch (e) {}
  try { await db.prepare("ALTER TABLE reader_comments ADD COLUMN target_type TEXT NOT NULL DEFAULT 'story'").run(); } catch (e) {}
  try { await db.prepare("ALTER TABLE reader_users ADD COLUMN email TEXT").run(); } catch (e) {}
  try { await db.prepare("ALTER TABLE reader_users ADD COLUMN profile_image TEXT").run(); } catch (e) {}
  try { await db.prepare("ALTER TABLE reader_favorites ADD COLUMN followed_at INTEGER NOT NULL DEFAULT 0").run(); } catch (e) {}
  await db.prepare("UPDATE reader_favorites SET followed_at=CAST(strftime('%s',created_at) AS INTEGER)*1000 WHERE followed_at=0").run();
  await db.prepare("CREATE UNIQUE INDEX IF NOT EXISTS reader_users_email_unique ON reader_users(email COLLATE NOCASE)").run();
}
async function notify(db,{recipient="__admin__",actor,kind,storyId,chapterIndex=null,targetId=null,message}) {
  if(!recipient||recipient===actor)return;
  await db.prepare("INSERT INTO site_notifications(id,recipient_id,actor_id,kind,story_id,chapter_index,target_id,message) VALUES(?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),recipient,actor,kind,storyId,chapterIndex,targetId,String(message||kind).slice(0,240)).run();
}
async function sessionUser(request, db) {
  const token = (request.headers.get("Authorization") || "").replace(/^Bearer\\s+/i, "").trim();
  if (!token) return null;
  const tokenHash=await digest(token),now=Math.floor(Date.now()/1000);
  const admin=await db.prepare("SELECT u.username,u.display_name,u.email,u.profile_image FROM admin_sessions s JOIN admin_users u ON u.id='__admin__' WHERE s.token_hash=? AND s.expires_at>?").bind(tokenHash,now).first();
  if(admin)return {id:"__admin__",...admin,is_admin:true};
  const row = await db.prepare("SELECT u.id, u.username, u.display_name, u.email, u.profile_image FROM reader_sessions s JOIN reader_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(tokenHash,now).first();
  return row || null;
}
export async function onRequestPost({ request, env }) {
  try {
    const db = env.DB;
    await schema(db);
    const body = await request.json();
    const action = String(body.action || "");
    if (action === "adminStatus") {
      const row=await db.prepare("SELECT id FROM admin_users LIMIT 1").first();
      return json({ok:true,configured:!!row});
    }
    if (action === "adminRegister") {
      if (!env.ADMIN_TOKEN || (request.headers.get("Authorization") || "") !== "Bearer " + env.ADMIN_TOKEN) return json({ok:false,error:"Cần xác minh quyền quản trị hiện tại để tạo tài khoản admin đầu tiên."},401);
      const exists=await db.prepare("SELECT id FROM admin_users LIMIT 1").first();
      if(exists)return json({ok:false,error:"Tài khoản quản trị đã được thiết lập. Hãy đăng nhập bằng tài khoản admin."},409);
      const username=String(body.username||"").trim().toLowerCase(),email=String(body.email||"").trim().toLowerCase(),password=String(body.password||""),displayName=String(body.displayName||username).trim().slice(0,40);
      if(!/^[a-z0-9_]{3,30}$/.test(username))return json({ok:false,error:"Tên đăng nhập cần 3–30 ký tự, chỉ gồm chữ thường, số và dấu gạch dưới."},400);
      if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)||email.length>254)return json({ok:false,error:"Email không hợp lệ."},400);
      if(password.length<8||password.length>128)return json({ok:false,error:"Mật khẩu cần ít nhất 8 ký tự."},400);
      const salt=randomToken().slice(0,32),hash=await passwordHash(password,salt);
      await db.prepare("INSERT INTO admin_users(id,username,email,display_name,salt,password_hash) VALUES('__admin__',?,?,?,?,?)").bind(username,email,displayName||username,salt,hash).run();
      const token=randomToken();await db.prepare("INSERT INTO admin_sessions(token_hash,expires_at) VALUES(?,?)").bind(await digest(token),Math.floor(Date.now()/1000)+2592000).run();
      return json({ok:true,token,user:{id:"__admin__",username,displayName:displayName||username,email,isAdmin:true}});
    }
    if (action === "adminLogin") {
      const login=String(body.username||"").trim().toLowerCase(),password=String(body.password||"");
      const row=await db.prepare("SELECT username,email,display_name,profile_image,salt,password_hash FROM admin_users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE").bind(login,login).first();
      if(!row||await passwordHash(password,row.salt)!==row.password_hash)return json({ok:false,error:"Tên đăng nhập hoặc mật khẩu admin không đúng."},401);
      const token=randomToken();await db.prepare("INSERT INTO admin_sessions(token_hash,expires_at) VALUES(?,?)").bind(await digest(token),Math.floor(Date.now()/1000)+2592000).run();
      return json({ok:true,token,user:{id:"__admin__",username:row.username,email:row.email,displayName:row.display_name,profileImage:row.profile_image||null,isAdmin:true}});
    }
    if (action === "register") {
      const username = String(body.username || "").trim().toLowerCase();
      const email = String(body.email || "").trim().toLowerCase();
      const displayName = String(body.displayName || username).trim().slice(0, 40);
      const password = String(body.password || "");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return json({ ok:false, error:"Bạn cần nhập một địa chỉ email hợp lệ." }, 400);
      if (!username || username.length > 100) return json({ ok:false, error:"Bạn cần nhập tên tài khoản (tối đa 100 ký tự)." }, 400);
      if (password.length < 8 || password.length > 128) return json({ ok:false, error:"Mật khẩu cần có ít nhất 8 ký tự." }, 400);
      const salt = randomToken().slice(0, 32);
      const hash = await passwordHash(password, salt);
      const id = crypto.randomUUID();
      try {
        await db.prepare("INSERT INTO reader_users (id,username,email,display_name,salt,password_hash) VALUES (?,?,?,?,?,?)").bind(id, username, email, displayName || username, salt, hash).run();
      } catch (e) { return json({ ok:false, error:"Tên tài khoản hoặc email đã được sử dụng." }, 409); }
      const token = randomToken();
      await db.prepare("INSERT INTO reader_sessions (token_hash,user_id,expires_at) VALUES (?,?,?)").bind(await digest(token), id, Math.floor(Date.now()/1000)+2592000).run();
      return json({ ok:true, token, user:{id,username,displayName:displayName || username} });
    }
    if (action === "login") {
      const username = String(body.username || "").trim().toLowerCase();
      const password = String(body.password || "");
      const user = await db.prepare("SELECT id,username,display_name,email,profile_image,salt,password_hash FROM reader_users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE").bind(username, username).first();
      if (!user || await passwordHash(password, user.salt) !== user.password_hash) return json({ok:false,error:"Tên tài khoản hoặc mật khẩu không đúng."}, 401);
      const token = randomToken();
      await db.prepare("INSERT INTO reader_sessions (token_hash,user_id,expires_at) VALUES (?,?,?)").bind(await digest(token), user.id, Math.floor(Date.now()/1000)+2592000).run();
      return json({ok:true,token,user:{id:user.id,username:user.username,displayName:user.display_name,email:user.email,profileImage:user.profile_image||null}});
    }
    if(action==="deleteComment" && env.ADMIN_TOKEN && (request.headers.get("Authorization")||"")==="Bearer "+env.ADMIN_TOKEN){
      const id=String(body.commentId||"");
      await db.prepare("DELETE FROM reader_comments WHERE id=?").bind(id).run();
      await db.prepare("DELETE FROM reader_comment_likes WHERE comment_id=?").bind(id).run();
      return json({ok:true});
    }
    const legacyAdminMode = !!env.ADMIN_TOKEN && (request.headers.get("Authorization") || "") === "Bearer " + env.ADMIN_TOKEN;
    const user = legacyAdminMode ? {id:"__admin__",username:"admin",display_name:"Quản trị viên",email:null,profile_image:null,is_admin:true} : await sessionUser(request, db);
    const adminMode=!!user?.is_admin;
    if (!user) return json({ok:false,error:"Phiên đăng nhập đã hết hạn. Hãy đăng nhập lại."}, 401);
    if (action === "me") return json({ok:true,user:{id:user.id,username:user.username,displayName:user.display_name,email:user.email,profileImage:user.profile_image,isAdmin:adminMode}});
    if (action === "profile") {
      const displayName=String(body.displayName||"").trim().slice(0,40);
      const profileImage=String(body.profileImage||"");
      if(!displayName) return json({ok:false,error:"Tên hiển thị không được để trống."},400);
      if(profileImage.length>700000) return json({ok:false,error:"Ảnh đại diện quá lớn. Hãy chọn ảnh nhỏ hơn."},400);
      if(user.is_admin)await db.prepare("UPDATE admin_users SET display_name=?,profile_image=? WHERE id='__admin__'").bind(displayName,profileImage||null).run();
      else await db.prepare("UPDATE reader_users SET display_name=?,profile_image=? WHERE id=?").bind(displayName,profileImage||null,user.id).run();
      return json({ok:true,user:{id:user.id,username:user.username,displayName,email:user.email,profileImage:profileImage||null}});
    }
    if (action === "changePassword") {
      const oldPassword=String(body.oldPassword||""),newPassword=String(body.newPassword||"");
      if(newPassword.length<8||newPassword.length>128) return json({ok:false,error:"Mật khẩu mới cần có ít nhất 8 ký tự."},400);
      const row=user.is_admin?await db.prepare("SELECT salt,password_hash FROM admin_users WHERE id='__admin__'").first():await db.prepare("SELECT salt,password_hash FROM reader_users WHERE id=?").bind(user.id).first();
      if(!row||await passwordHash(oldPassword,row.salt)!==row.password_hash) return json({ok:false,error:"Mật khẩu hiện tại không đúng."},400);
      const salt=randomToken().slice(0,32),hash=await passwordHash(newPassword,salt);
      if(user.is_admin)await db.prepare("UPDATE admin_users SET salt=?,password_hash=? WHERE id='__admin__'").bind(salt,hash).run();
      else await db.prepare("UPDATE reader_users SET salt=?,password_hash=? WHERE id=?").bind(salt,hash,user.id).run();
      return json({ok:true});
    }
    if (action === "history") {
      if(body.storyId){
        const storyId=String(body.storyId).slice(0,100),chapterIndex=Math.max(0,Math.floor(Number(body.chapterIndex)||0));
        await db.prepare("INSERT INTO reader_history(user_id,story_id,chapter_index,read_at) VALUES(?,?,?,?) ON CONFLICT(user_id,story_id,chapter_index) DO UPDATE SET read_at=excluded.read_at").bind(user.id,storyId,chapterIndex,Date.now()).run();
      }
      const rows=await db.prepare("SELECT story_id AS storyId,chapter_index AS chapterIndex,read_at AS readAt FROM reader_history WHERE user_id=? ORDER BY read_at DESC LIMIT 100").bind(user.id).all();
      return json({ok:true,history:rows.results||[]});
    }
    if (action === "logout") {
      const token=(request.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"").trim();
      const hash=await digest(token);
      await db.prepare("DELETE FROM reader_sessions WHERE token_hash=?").bind(hash).run();
      await db.prepare("DELETE FROM admin_sessions WHERE token_hash=?").bind(hash).run();
      return json({ok:true});
    }
    if (action === "favorites") {
      const rows=await db.prepare("SELECT story_id AS storyId, followed_at AS followedAt FROM reader_favorites WHERE user_id=? ORDER BY created_at DESC").bind(user.id).all();
      return json({ok:true,storyIds:(rows.results||[]).map(r=>r.storyId),favorites:rows.results||[]});
    }
    if (action === "notifications") {
      const events=await db.prepare("SELECT n.id,n.kind,n.story_id AS storyId,n.chapter_index AS chapterIndex,n.target_id AS targetId,n.message,n.created_at AS createdAt,COALESCE(au.display_name,u.display_name,CASE WHEN n.actor_id='__admin__' THEN 'Quản trị viên' ELSE 'Độc giả' END) AS displayName FROM site_notifications n LEFT JOIN reader_users u ON u.id=n.actor_id LEFT JOIN admin_users au ON n.actor_id='__admin__' WHERE n.recipient_id=? ORDER BY n.created_at DESC LIMIT 200").bind(user.id).all();
      const rows=await db.prepare("SELECT c.id,c.story_id AS storyId,c.body,c.reply_to AS replyTo,c.created_at AS createdAt,COALESCE(au.display_name,u.display_name,CASE WHEN c.user_id='__admin__' THEN 'Quản trị viên' ELSE 'Độc giả' END) AS displayName,p.body AS parentBody FROM reader_comments c JOIN reader_comments p ON p.id=c.reply_to LEFT JOIN reader_users u ON u.id=c.user_id LEFT JOIN admin_users au ON c.user_id='__admin__' WHERE p.user_id=? AND c.user_id<>? ORDER BY c.created_at DESC LIMIT 100").bind(user.id,user.id).all();
      return json({ok:true,replies:rows.results||[],events:events.results||[]});
    }
    if (action === "favorite") {
      const storyId=String(body.storyId||"").slice(0,100);
      if(!storyId) return json({ok:false,error:"Thiếu mã truyện."},400);
      const found=await db.prepare("SELECT 1 AS yes FROM reader_favorites WHERE user_id=? AND story_id=?").bind(user.id,storyId).first();
      if(found) await db.prepare("DELETE FROM reader_favorites WHERE user_id=? AND story_id=?").bind(user.id,storyId).run();
      else {await db.prepare("INSERT INTO reader_favorites (user_id,story_id,followed_at) VALUES (?,?,?)").bind(user.id,storyId,Date.now()).run();await notify(db,{actor:user.id,kind:"favorite",storyId,message:"Đã lưu truyện của bạn"});}
      return json({ok:true,saved:!found});
    }
    if (action === "voteStatus") {
      const storyId=String(body.storyId||"").slice(0,100);
      const found=await db.prepare("SELECT 1 AS yes FROM reader_votes WHERE user_id=? AND story_id=?").bind(user.id,storyId).first();
      const count=await db.prepare("SELECT COUNT(*) AS total FROM reader_votes WHERE story_id=?").bind(storyId).first();
      return json({ok:true,voted:!!found,count:count.total});
    }
    if (action === "vote") {
      const storyId=String(body.storyId||"").slice(0,100);
      if(!storyId) return json({ok:false,error:"Thiếu mã truyện."},400);
      const found=await db.prepare("SELECT 1 AS yes FROM reader_votes WHERE user_id=? AND story_id=?").bind(user.id,storyId).first();
      if(found) await db.prepare("DELETE FROM reader_votes WHERE user_id=? AND story_id=?").bind(user.id,storyId).run();
      else {await db.prepare("INSERT INTO reader_votes (user_id,story_id) VALUES (?,?)").bind(user.id,storyId).run();await notify(db,{actor:user.id,kind:"vote",storyId,message:"Có lượt bình chọn mới cho truyện"});}
      const count=await db.prepare("SELECT COUNT(*) AS total FROM reader_votes WHERE story_id=?").bind(storyId).first();
      return json({ok:true,voted:!found,count:count.total});
    }
    if (action === "comments") {
      const storyId=String(body.storyId||"").slice(0,100),targetType=body.targetType==="chapter"?"chapter":"story",chapterIndex=targetType==="chapter"?Math.max(0,Math.floor(Number(body.chapterIndex)||0)):null;
      const rows=await db.prepare("SELECT c.id,c.user_id,c.body,c.reply_to,c.chapter_index,c.target_type,c.created_at,COALESCE(au.display_name,u.display_name,CASE WHEN c.user_id='__admin__' THEN 'Quản trị viên' ELSE 'Độc giả' END) AS display_name,(SELECT COUNT(*) FROM reader_comment_likes l WHERE l.comment_id=c.id) AS likes,(SELECT COUNT(*) FROM reader_comment_likes l WHERE l.comment_id=c.id AND l.user_id=?) AS liked FROM reader_comments c LEFT JOIN reader_users u ON u.id=c.user_id LEFT JOIN admin_users au ON c.user_id='__admin__' WHERE c.story_id=? AND c.target_type=? AND (c.chapter_index IS ? OR c.chapter_index=?) ORDER BY c.created_at ASC LIMIT 200").bind(user.id,storyId,targetType,chapterIndex,chapterIndex).all();
      return json({ok:true,comments:rows.results||[]});
    }
    if (action === "comment") {
      const storyId=String(body.storyId||"").slice(0,100);
      const comment=String(body.comment||"").trim();
      const replyTo=String(body.replyTo||"").slice(0,100)||null,targetType=body.targetType==="chapter"?"chapter":"story",chapterIndex=targetType==="chapter"?Math.max(0,Math.floor(Number(body.chapterIndex)||0)):null;
      if(!storyId || !comment || comment.length>2000) return json({ok:false,error:"Bình luận cần từ 1 đến 2.000 ký tự."},400);
      if(replyTo){const parent=await db.prepare("SELECT id FROM reader_comments WHERE id=? AND story_id=?").bind(replyTo,storyId).first();if(!parent)return json({ok:false,error:"Bình luận được trả lời không còn tồn tại."},404);}
      const id=crypto.randomUUID();
      await db.prepare("INSERT INTO reader_comments (id,user_id,story_id,body,reply_to,chapter_index,target_type) VALUES (?,?,?,?,?,?,?)").bind(id,user.id,storyId,comment,replyTo,chapterIndex,targetType).run();
      if(replyTo){const parent=await db.prepare("SELECT user_id FROM reader_comments WHERE id=?").bind(replyTo).first();await notify(db,{recipient:parent?.user_id,actor:user.id,kind:"reply",storyId,targetId:replyTo,message:"Có người trả lời bình luận của bạn"});}
      else await notify(db,{actor:user.id,kind:"comment",storyId,chapterIndex,message:targetType==="chapter"?"Có bình luận mới ở chương truyện":"Có bình luận mới trong truyện"});
      return json({ok:true,id});
    }
    if (action === "commentLike") {
      const id=String(body.commentId||"");
      const found=await db.prepare("SELECT 1 AS yes FROM reader_comment_likes WHERE user_id=? AND comment_id=?").bind(user.id,id).first();
      if(found) await db.prepare("DELETE FROM reader_comment_likes WHERE user_id=? AND comment_id=?").bind(user.id,id).run();
      else {await db.prepare("INSERT INTO reader_comment_likes (user_id,comment_id) VALUES (?,?)").bind(user.id,id).run();const owner=await db.prepare("SELECT user_id,story_id FROM reader_comments WHERE id=?").bind(id).first();if(owner)await notify(db,{recipient:owner.user_id,actor:user.id,kind:"commentLike",storyId:owner.story_id,targetId:id,message:"Có người thích bình luận của bạn"});}
      const count=await db.prepare("SELECT COUNT(*) AS total FROM reader_comment_likes WHERE comment_id=?").bind(id).first();
      return json({ok:true,liked:!found,count:count.total});
    }
    if (action === "chapterLikeStatus" || action === "chapterFavoriteStatus") {
      const storyId=String(body.storyId||"").slice(0,100),chapterIndex=Math.max(0,Math.floor(Number(body.chapterIndex)||0)),table=action==="chapterLikeStatus"?"chapter_likes":"chapter_favorites";
      const own=await db.prepare("SELECT 1 AS yes FROM "+table+" WHERE user_id=? AND story_id=? AND chapter_index=?").bind(user.id,storyId,chapterIndex).first();
      const count=await db.prepare("SELECT COUNT(*) AS total FROM "+table+" WHERE story_id=? AND chapter_index=?").bind(storyId,chapterIndex).first();
      return json({ok:true,active:!!own,count:count.total||0});
    }
    if (action === "chapterLike" || action === "chapterFavorite") {
      const storyId=String(body.storyId||"").slice(0,100),chapterIndex=Math.max(0,Math.floor(Number(body.chapterIndex)||0)),table=action==="chapterLike"?"chapter_likes":"chapter_favorites";
      if(!storyId)return json({ok:false,error:"Thiếu mã truyện."},400);
      const found=await db.prepare("SELECT 1 AS yes FROM "+table+" WHERE user_id=? AND story_id=? AND chapter_index=?").bind(user.id,storyId,chapterIndex).first();
      if(found)await db.prepare("DELETE FROM "+table+" WHERE user_id=? AND story_id=? AND chapter_index=?").bind(user.id,storyId,chapterIndex).run();
      else {await db.prepare("INSERT INTO "+table+"(user_id,story_id,chapter_index) VALUES(?,?,?)").bind(user.id,storyId,chapterIndex).run();await notify(db,{actor:user.id,kind:action,storyId,chapterIndex,message:action==="chapterLike"?"Có người thích chương truyện":"Có người lưu chương truyện"});}
      const count=await db.prepare("SELECT COUNT(*) AS total FROM "+table+" WHERE story_id=? AND chapter_index=?").bind(storyId,chapterIndex).first();
      return json({ok:true,active:!found,count:count.total||0});
    }
    if (action === "chapterRatingStatus") {
      const storyId=String(body.storyId||"").slice(0,100),chapterIndex=Math.max(0,Math.floor(Number(body.chapterIndex)||0));
      const own=await db.prepare("SELECT rating FROM chapter_ratings WHERE user_id=? AND story_id=? AND chapter_index=?").bind(user.id,storyId,chapterIndex).first();
      const stats=await db.prepare("SELECT AVG(rating) AS average,COUNT(*) AS total FROM chapter_ratings WHERE story_id=? AND chapter_index=?").bind(storyId,chapterIndex).first();
      return json({ok:true,rating:own?.rating||0,average:Number(stats.average||0),count:stats.total||0});
    }
    if (action === "chapterRate") {
      const storyId=String(body.storyId||"").slice(0,100),chapterIndex=Math.max(0,Math.floor(Number(body.chapterIndex)||0)),rating=Math.floor(Number(body.rating));
      if(!storyId||rating<1||rating>5)return json({ok:false,error:"Hãy chọn mức đánh giá từ 1 đến 5 sao."},400);
      const prior=await db.prepare("SELECT rating FROM chapter_ratings WHERE user_id=? AND story_id=? AND chapter_index=?").bind(user.id,storyId,chapterIndex).first();
      await db.prepare("INSERT INTO chapter_ratings(user_id,story_id,chapter_index,rating) VALUES(?,?,?,?) ON CONFLICT(user_id,story_id,chapter_index) DO UPDATE SET rating=excluded.rating,updated_at=CURRENT_TIMESTAMP").bind(user.id,storyId,chapterIndex,rating).run();
      if(!prior)await notify(db,{actor:user.id,kind:"chapterRating",storyId,chapterIndex,message:"Có đánh giá mới cho chương truyện"});
      const stats=await db.prepare("SELECT AVG(rating) AS average,COUNT(*) AS total FROM chapter_ratings WHERE story_id=? AND chapter_index=?").bind(storyId,chapterIndex).first();
      return json({ok:true,rating,average:Number(stats.average||0),count:stats.total||0});
    }
    if (action === "ratingStatus") {
      const storyId=String(body.storyId||"").slice(0,100);
      const own=await db.prepare("SELECT rating FROM reader_ratings WHERE user_id=? AND story_id=?").bind(user.id,storyId).first();
      const stats=await db.prepare("SELECT AVG(rating) AS average,COUNT(*) AS total FROM reader_ratings WHERE story_id=?").bind(storyId).first();
      return json({ok:true,rating:own?.rating||0,average:Number(stats.average||0),count:stats.total||0});
    }
    if (action === "rate") {
      const storyId=String(body.storyId||"").slice(0,100),rating=Math.floor(Number(body.rating));
      if(!storyId||rating<1||rating>5)return json({ok:false,error:"Hãy chọn mức đánh giá từ 1 đến 5 sao."},400);
      const prior=await db.prepare("SELECT rating FROM reader_ratings WHERE user_id=? AND story_id=?").bind(user.id,storyId).first();
      await db.prepare("INSERT INTO reader_ratings(user_id,story_id,rating) VALUES(?,?,?) ON CONFLICT(user_id,story_id) DO UPDATE SET rating=excluded.rating,updated_at=CURRENT_TIMESTAMP").bind(user.id,storyId,rating).run();
      if(!prior)await notify(db,{actor:user.id,kind:"rating",storyId,message:"Có đánh giá mới cho truyện"});
      const stats=await db.prepare("SELECT AVG(rating) AS average,COUNT(*) AS total FROM reader_ratings WHERE story_id=?").bind(storyId).first();
      return json({ok:true,rating,average:Number(stats.average||0),count:stats.total||0});
    }
    if (action === "deleteComment") {
      const id=String(body.commentId||"");
      if(adminMode)await db.prepare("DELETE FROM reader_comments WHERE id=?").bind(id).run();
      else await db.prepare("DELETE FROM reader_comments WHERE id=? AND user_id=?").bind(id,user.id).run();
      await db.prepare("DELETE FROM reader_comment_likes WHERE comment_id=?").bind(id).run();
      return json({ok:true});
    }
    return json({ok:false,error:"Thao tác không hợp lệ."},400);
  } catch (error) {
    console.error("Reader auth API error:", error);
    return json({ok:false,error:"Máy chủ chưa xử lý được yêu cầu. Vui lòng thử lại."},500);
  }
}
