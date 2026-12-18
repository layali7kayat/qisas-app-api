// Only these two protected system categories are auto-created.
// Legacy built-in categories are intentionally NOT seeded again; the admin-created
// categories with newer IDs remain the source of truth.
const CATEGORIES=[
{slug:'coming-soon',title:'قريباً',emoji:'⏳',sort_order:3},
{slug:'short-stories',title:'قصص قصيرة',emoji:'📖',sort_order:99}
];

const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{
 status,
 headers:{
  'Content-Type':'application/json; charset=utf-8',
  'Cache-Control':'no-store',
  ...headers
 }
});

const corsHeaders=(origin)=>({
 'Access-Control-Allow-Origin':origin||'*',
 'Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS',
 'Access-Control-Allow-Headers':'Content-Type,Authorization,X-Visitor-ID',
 'Vary':'Origin'
});

function validOrigin(origin){
 // Native Android requests may omit Origin. Android WebView commonly uses
 // https://localhost; some local WebViews send the opaque origin 'null'.
 return !origin||
 origin==='null'||
 /^https:\/\/[a-z0-9-]+\.netlify\.app$/i.test(origin)||
 /^https?:\/\/localhost(:\d+)?$/i.test(origin)||
 /^capacitor:\/\/localhost$/i.test(origin);
}

function respond(req,data,status=200){
 return json(data,status,corsHeaders(req.headers.get('Origin')));
}

const ADMIN_EMAIL='layali.7kayat@gmail.com';
const ADMIN_GOOGLE_AUDIENCE='329604815492-em2u177fg9u5k7jmje1kojvgbfb8b1ff.apps.googleusercontent.com';
const ADMIN_SESSION_SECONDS=30*24*60*60;

async function verifyAdminGoogleToken(idToken){
 if(!idToken)return false;
 try{
  const response=await fetch('https://oauth2.googleapis.com/tokeninfo?id_token='+encodeURIComponent(idToken));
  if(!response.ok)return false;
  const claims=await response.json();
  const issuer=['accounts.google.com','https://accounts.google.com'].includes(String(claims.iss||''));
  const audience=String(claims.aud||'')===ADMIN_GOOGLE_AUDIENCE;
  const notExpired=Number(claims.exp)>Math.floor(Date.now()/1000);
  const verified=String(claims.email_verified)==='true';
  const isAdmin=String(claims.email||'').trim().toLowerCase()===ADMIN_EMAIL;
  return Boolean(claims.sub)&&issuer&&audience&&notExpired&&verified&&isAdmin;
 }catch(_){return false;}
}

async function adminOk(req,env){
 // Admin requests use a random, revocable D1-backed session token. A Google ID
 // token remains accepted temporarily for backwards compatibility/migration.
 const authorization=req.headers.get('Authorization')||'';
 const token=authorization.startsWith('Bearer ')?authorization.slice(7).trim():'';
 if(!token)return false;
 if(token.startsWith('dramio_admin_')){
  try{
   const tokenHash=await sha256Hex(token);
   const row=await env.DB.prepare('SELECT expires_at,revoked_at FROM admin_sessions WHERE token_hash=?').bind(tokenHash).first();
   const now=Math.floor(Date.now()/1000);
   if(!row||row.revoked_at||Number(row.expires_at)<=now)return false;
   // Sliding expiration: an actively used admin session stays alive for 30 days
   // from its latest successful request, without requiring another Google login.
   await env.DB.prepare('UPDATE admin_sessions SET expires_at=? WHERE token_hash=? AND revoked_at IS NULL AND expires_at>?')
    .bind(now+ADMIN_SESSION_SECONDS,tokenHash,now).run();
   return true;
  }catch(_){return false;}
 }
 return await verifyAdminGoogleToken(token);
}

function id(){
 return crypto.randomUUID();
}

// D1-backed abuse controls for public view and analytics endpoints.
async function rateLimit(env,key,limit,windowSeconds){
 const now=Math.floor(Date.now()/1000);
 const windowStart=Math.floor(now/windowSeconds)*windowSeconds;
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS worker_rate_limits(
  rate_key TEXT NOT NULL,window_start INTEGER NOT NULL,request_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(rate_key,window_start))`).run();
 const row=await env.DB.prepare(`INSERT INTO worker_rate_limits(rate_key,window_start,request_count)
  VALUES(?,?,1) ON CONFLICT(rate_key,window_start) DO UPDATE SET request_count=request_count+1
  RETURNING request_count`).bind(key,windowStart).first();
 return Number(row?.request_count||0)<=limit;
}
async function requestIdentity(req,visitorId=''){
 const ip=String(req.headers.get('CF-Connecting-IP')||'unknown');
 const ipHash=await sha256Hex(ip);
 const visitorHash=visitorId?await sha256Hex(visitorId):'';
 return {ipKey:'ip:'+ipHash,visitorKey:visitorHash?'visitor:'+visitorHash:''};
}

function safeFile(name){
 return String(name||'file')
  .replace(/[^a-zA-Z0-9._-]/g,'_')
  .slice(-100)||'file';
}


function b64url(input){
 const bytes=typeof input==='string'?new TextEncoder().encode(input):new Uint8Array(input);
 let binary=''; for(const b of bytes)binary+=String.fromCharCode(b);
 return btoa(binary).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function fcmAccessToken(env){
 if(!env.FCM_PROJECT_ID||!env.FCM_CLIENT_EMAIL||!env.FCM_PRIVATE_KEY)throw new Error('FCM service account secrets are not configured');
 const now=Math.floor(Date.now()/1000);
 const header=b64url(JSON.stringify({alg:'RS256',typ:'JWT'}));
 const claim=b64url(JSON.stringify({iss:env.FCM_CLIENT_EMAIL,scope:'https://www.googleapis.com/auth/firebase.messaging',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+3600}));
 const unsigned=header+'.'+claim;
 const pem=env.FCM_PRIVATE_KEY.replace(/\\n/g,'\n').replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,'');
 const der=Uint8Array.from(atob(pem),c=>c.charCodeAt(0));
 const key=await crypto.subtle.importKey('pkcs8',der,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
 const signature=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,new TextEncoder().encode(unsigned));
 const assertion=unsigned+'.'+b64url(signature);
 const response=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion})});
 if(!response.ok)throw new Error('FCM OAuth token request failed');
 return (await response.json()).access_token;
}
async function sendPushToVisitor(env,visitor,title,body,type='general',extra={}){
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_devices(
  id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,fcm_token TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(visitor_id,fcm_token))`).run();
 const rows=await env.DB.prepare('SELECT DISTINCT fcm_token FROM push_devices WHERE visitor_id=?').bind(visitor).all();
 if(!rows.results?.length)return {sent:0};
 const access=await fcmAccessToken(env); let sent=0;
 for(const row of rows.results){
  const response=await fetch(`https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`,{
   method:'POST',headers:{Authorization:`Bearer ${access}`,'Content-Type':'application/json'},
   body:JSON.stringify({message:{token:row.fcm_token,data:{type,title,body,...Object.fromEntries(Object.entries(extra).map(([k,v])=>[k,String(v)]))},android:{priority:'HIGH'}}})
  });
  if(response.ok)sent++;
  else if(response.status===404||response.status===400)await env.DB.prepare('DELETE FROM push_devices WHERE visitor_id=? AND fcm_token=?').bind(visitor,row.fcm_token).run();
  else console.error('FCM direct notification failed',response.status,await response.text());
 }
 return {sent};
}
async function sendPushToStorySubscribers(env,storyId,title,body){
 const rows=await env.DB.prepare(`SELECT DISTINCT visitor_id,fcm_token FROM story_notification_subscriptions
  WHERE story_id=? AND enabled=1`).bind(Number(storyId)).all();
 if(!rows.results?.length)return {sent:0};
 const access=await fcmAccessToken(env); let sent=0;
 for(const row of rows.results){
  const response=await fetch(`https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`,{
   method:'POST',headers:{Authorization:`Bearer ${access}`,'Content-Type':'application/json'},
   body:JSON.stringify({message:{token:row.fcm_token,data:{type:'story_interest',title,body,story_id:String(storyId)},android:{priority:'HIGH'}}})
  });
  if(response.ok)sent++;
  else if(response.status===404||response.status===400){
   await env.DB.prepare('DELETE FROM story_notification_subscriptions WHERE visitor_id=? AND story_id=? AND fcm_token=?').bind(row.visitor_id,Number(storyId),row.fcm_token).run();
  } else console.error('FCM interest notification failed',response.status,await response.text());
 }
 return {sent};
}
async function sendPushToAll(env,title,body,type='general'){
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_devices(
  id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,fcm_token TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(visitor_id,fcm_token))`).run();
 const rows=await env.DB.prepare('SELECT DISTINCT visitor_id,fcm_token FROM push_devices').all();
 if(!rows.results?.length)return {sent:0};
 const access=await fcmAccessToken(env); let sent=0;
 for(const row of rows.results){
  const response=await fetch(`https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`,{
   method:'POST',headers:{Authorization:`Bearer ${access}`,'Content-Type':'application/json'},
   body:JSON.stringify({message:{token:row.fcm_token,data:{type,title,body},android:{priority:'HIGH'}}})
  });
  if(response.ok)sent++;
  else if(response.status===404||response.status===400)await env.DB.prepare('DELETE FROM push_devices WHERE visitor_id=? AND fcm_token=?').bind(row.visitor_id,row.fcm_token).run();
  else console.error('FCM broadcast failed',response.status,await response.text());
 }
 return {sent};
}

async function notifyCommentReply(env,parentCommentId,storyId,storyTitle,replyText,replyName,options={}){
 const characterReply=Boolean(options.characterReply);
 const senderAvatar=String(options.senderAvatar||'app');
 const noticeType=characterReply?'character_reply':'comment_reply';

 const parent=await env.DB.prepare('SELECT visitor_token FROM comments WHERE id=? AND story_id=?').bind(Number(parentCommentId),Number(storyId)).first();
 const visitor=String(parent?.visitor_token||'');
 if(!visitor)return;
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS user_notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'welcome',sender_name TEXT NOT NULL DEFAULT 'Dramio',sender_avatar TEXT NOT NULL DEFAULT 'app',
  story_id TEXT,comment_id TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
 const notificationColumns=await env.DB.prepare('PRAGMA table_info(user_notifications)').all();
 for(const column of ['story_id','comment_id'])if(!(notificationColumns.results||[]).some(c=>c.name===column))await env.DB.prepare(`ALTER TABLE user_notifications ADD COLUMN ${column} TEXT`).run();
 const replyTitle=String(replyName||'الشخصية');
 const replyBody='رد على تعليقك';
 await env.DB.prepare(`INSERT INTO user_notifications(visitor_id,title,body,type,sender_name,sender_avatar,story_id,comment_id)
  VALUES(?,?,?, ?,?,?,?,?)`).bind(visitor,replyTitle,replyBody,noticeType,replyName,senderAvatar,String(storyId),String(parentCommentId)).run();
 const devices=await env.DB.prepare('SELECT DISTINCT fcm_token FROM push_devices WHERE visitor_id=?').bind(visitor).all();
 if(!devices.results?.length)return;
 let access;
 try{access=await fcmAccessToken(env);}catch(error){console.error('FCM reply credentials unavailable; in-app notification was saved',String(error?.message||error));return;}
 for(const row of devices.results){
  const response=await fetch(`https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`,{
   method:'POST',headers:{Authorization:`Bearer ${access}`,'Content-Type':'application/json'},
   body:JSON.stringify({message:{token:row.fcm_token,data:{type:noticeType,story_id:String(storyId),comment_id:String(parentCommentId),title:replyTitle,body:replyBody,sender_name:String(replyName||''),sender_avatar:senderAvatar},android:{priority:'HIGH'}}})
  });
  if(!response.ok){const err=await response.text();if(response.status===404||response.status===400)await env.DB.prepare('DELETE FROM push_devices WHERE visitor_id=? AND fcm_token=?').bind(visitor,row.fcm_token).run();else console.error('FCM reply send failed',response.status,err);}
 }
}

async function notifyStorySubscribers(env,storyId,storyTitle,episodeTitle){
 const rows=await env.DB.prepare('SELECT DISTINCT visitor_id,fcm_token FROM story_notification_subscriptions WHERE story_id=? AND enabled=1').bind(Number(storyId)).all();
 if(!rows.results?.length)return;
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS user_notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'welcome',sender_name TEXT NOT NULL DEFAULT 'Dramio',sender_avatar TEXT NOT NULL DEFAULT 'app',
  story_id TEXT,comment_id TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
 const cols=await env.DB.prepare('PRAGMA table_info(user_notifications)').all();
 if(!(cols.results||[]).some(c=>c.name==='story_id'))await env.DB.prepare('ALTER TABLE user_notifications ADD COLUMN story_id TEXT').run();
 if(!(cols.results||[]).some(c=>c.name==='comment_id'))await env.DB.prepare('ALTER TABLE user_notifications ADD COLUMN comment_id TEXT').run();
 const title='حلقة جديدة: '+storyTitle;
 // Save every in-app notification even if Firebase credentials need attention.
 let access;
 try{access=await fcmAccessToken(env);}catch(error){console.error('FCM story credentials unavailable; in-app notifications were saved',String(error?.message||error));}
 for(const row of rows.results){
  await env.DB.prepare(`INSERT INTO user_notifications(visitor_id,title,body,type,sender_name,sender_avatar,story_id)
   VALUES(?,?,?,'new_episode','Dramio','app',?)`).bind(row.visitor_id,title,episodeTitle,String(storyId)).run();
  if(!access)continue;
  const response=await fetch(`https://fcm.googleapis.com/v1/projects/${env.FCM_PROJECT_ID}/messages:send`,{
   method:'POST',headers:{Authorization:`Bearer ${access}`,'Content-Type':'application/json'},
   body:JSON.stringify({message:{token:row.fcm_token,data:{type:'new_episode',title,body:episodeTitle,story_id:String(storyId)},android:{priority:'HIGH'}}})
  });
  if(!response.ok){const err=await response.text(); if(response.status===404||response.status===400){await env.DB.prepare('DELETE FROM story_notification_subscriptions WHERE story_id=? AND fcm_token=?').bind(Number(storyId),row.fcm_token).run();} else console.error('FCM send failed',response.status,err);}
 }
}

async function ensureShortsEngagementSchema(env){
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS short_likes(
  short_id INTEGER NOT NULL,visitor_token TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(short_id,visitor_token),FOREIGN KEY(short_id) REFERENCES shorts(id) ON DELETE CASCADE
 )`).run();
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS short_comments(
  id INTEGER PRIMARY KEY AUTOINCREMENT,short_id INTEGER NOT NULL,parent_id INTEGER,visitor_token TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT 'زائر',content TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(short_id) REFERENCES shorts(id) ON DELETE CASCADE,
  FOREIGN KEY(parent_id) REFERENCES short_comments(id) ON DELETE CASCADE
 )`).run();
 await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_short_comments_thread ON short_comments(short_id,created_at,id)').run();
}

async function ensureShortsSchema(env){
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS shorts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,video_path TEXT NOT NULL,
  cover_path TEXT NOT NULL DEFAULT '',story_id INTEGER,sort_order INTEGER NOT NULL DEFAULT 0,
  is_published INTEGER NOT NULL DEFAULT 1,views INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(story_id) REFERENCES stories(id) ON DELETE CASCADE
 )`).run();
 await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_shorts_published_order ON shorts(is_published,sort_order,created_at)').run();
}

async function ensureCategories(env){
 const stmt=env.DB.prepare(
  'INSERT OR IGNORE INTO categories (name,slug,sort_order,is_active) VALUES (?,?,?,1)'
 );
 await env.DB.batch(CATEGORIES.map(c=>stmt.bind(c.title,c.slug,c.sort_order)));
 // Keep built-in categories in their intended homepage order.
 await env.DB.batch(CATEGORIES.map(c=>env.DB.prepare(
  'UPDATE categories SET name=?,sort_order=?,is_active=1 WHERE slug=?'
 ).bind(c.title,c.sort_order,c.slug)));
 // Keep a normalized many-to-many relation while preserving category_id for older clients.
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS story_categories (
   story_id INTEGER NOT NULL, category_id INTEGER NOT NULL,
   PRIMARY KEY(story_id,category_id),
   FOREIGN KEY(story_id) REFERENCES stories(id) ON DELETE CASCADE,
   FOREIGN KEY(category_id) REFERENCES categories(id) ON DELETE CASCADE
 )`).run();
 await env.DB.prepare(`INSERT OR IGNORE INTO story_categories(story_id,category_id)
   SELECT id,category_id FROM stories WHERE category_id IS NOT NULL`).run();
 // Add pending_category_ids without requiring a manual migration on existing D1 databases.
 const columns=await env.DB.prepare('PRAGMA table_info(stories)').all();
 if(!(columns.results||[]).some(c=>c.name==='pending_category_ids')){
  try{
   await env.DB.prepare('ALTER TABLE stories ADD COLUMN pending_category_ids TEXT').run();
  }catch(error){
   const refreshed=await env.DB.prepare('PRAGMA table_info(stories)').all();
   if(!(refreshed.results||[]).some(c=>c.name==='pending_category_ids'))throw error;
  }
 }
 const storyColumnsNow=await env.DB.prepare('PRAGMA table_info(stories)').all();
 const addColumnIfMissing=async(table,column,definition)=>{
  const info=await env.DB.prepare(`PRAGMA table_info(${table})`).all();
  if(!(info.results||[]).some(c=>c.name===column)) await env.DB.prepare(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`).run();
 };
 await addColumnIfMissing('stories','media_type',"TEXT NOT NULL DEFAULT 'audio'");
 await addColumnIfMissing('stories','video_url','TEXT');
 await addColumnIfMissing('story_parts','video_url','TEXT');
 if(!(storyColumnsNow.results||[]).some(c=>c.name==='story_type')){
  await env.DB.prepare("ALTER TABLE stories ADD COLUMN story_type TEXT NOT NULL DEFAULT 'audio'").run();
 }
 const storyColumnsAfterType=await env.DB.prepare('PRAGMA table_info(stories)').all();
 if(!(storyColumnsAfterType.results||[]).some(c=>c.name==='story_text')){
  await env.DB.prepare('ALTER TABLE stories ADD COLUMN story_text TEXT').run();
 }
 const storyColumnsAfterFirstTitle=await env.DB.prepare('PRAGMA table_info(stories)').all();
 if(!(storyColumnsAfterFirstTitle.results||[]).some(c=>c.name==='first_part_title')){
  await env.DB.prepare("ALTER TABLE stories ADD COLUMN first_part_title TEXT NOT NULL DEFAULT ''").run();
 }
 const partColumns=await env.DB.prepare('PRAGMA table_info(story_parts)').all();
 if(!(partColumns.results||[]).some(c=>c.name==='description')){
  await env.DB.prepare('ALTER TABLE story_parts ADD COLUMN description TEXT').run();
 }
 if(!(partColumns.results||[]).some(c=>c.name==='is_side_episode')){
  await env.DB.prepare('ALTER TABLE story_parts ADD COLUMN is_side_episode INTEGER NOT NULL DEFAULT 0').run();
 }
 if(!(partColumns.results||[]).some(c=>c.name==='content_text')){
  await env.DB.prepare('ALTER TABLE story_parts ADD COLUMN content_text TEXT').run();
 }
 await ensureShortsSchema(env);
 await env.DB.batch([
  env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_reward_likes(transaction_id TEXT PRIMARY KEY,visitor_id TEXT NOT NULL,story_id INTEGER NOT NULL,character_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`),
  env.DB.prepare(`CREATE TABLE IF NOT EXISTS side_episode_unlocks(visitor_id TEXT NOT NULL,story_id INTEGER NOT NULL,part_id INTEGER NOT NULL,transaction_id TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(visitor_id,part_id))`),
  env.DB.prepare(`CREATE TABLE IF NOT EXISTS admob_reward_claims(nonce TEXT PRIMARY KEY,transaction_id TEXT NOT NULL UNIQUE,visitor_id TEXT NOT NULL,reward_kind TEXT NOT NULL,story_id INTEGER NOT NULL,target_key TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`)
 ]);
}

async function categoryIdBySlug(env,slug){
 const row=await env.DB.prepare('SELECT id FROM categories WHERE slug=? AND is_active=1').bind(slug).first();
 if(!row)throw new Error('التصنيف الخاص غير موجود: '+slug);
 return Number(row.id);
}

async function attachStoryCategories(env, stories){
 const rows=(stories||[]);
 if(!rows.length)return rows.map(s=>({...s,category_ids:[String(s.category_id)],category_titles:[]}));
 const links=await env.DB.prepare(`SELECT sc.story_id,sc.category_id,c.name AS category_title
   FROM story_categories sc JOIN categories c ON c.id=sc.category_id
   ORDER BY c.sort_order,c.id`).all();
 const map=new Map();
 for(const row of links.results||[]){
  const key=String(row.story_id); if(!map.has(key))map.set(key,{ids:[],titles:[]});
  map.get(key).ids.push(String(row.category_id)); map.get(key).titles.push(row.category_title);
 }
 return rows.map(s=>{
  const related=map.get(String(s.id));
  const fallback=String(s.category_id||'');
  return {...s,category_ids:related?.ids?.length?related.ids:(fallback?[fallback]:[]),category_titles:related?.titles||[]};
 });
}

async function saveStoryCategories(env, storyId, categoryIds){
 const ids=[...new Set((categoryIds||[]).map(Number).filter(n=>Number.isInteger(n)&&n>0))];
 if(!ids.length)throw new Error('اختاري تصنيفًا واحدًا على الأقل');
 const placeholders=ids.map(()=>'?').join(',');
 const found=await env.DB.prepare(`SELECT id FROM categories WHERE is_active=1 AND id IN (${placeholders})`).bind(...ids).all();
 if((found.results||[]).length!==ids.length)throw new Error('أحد التصنيفات المختارة غير موجود');
 await env.DB.prepare('DELETE FROM story_categories WHERE story_id=?').bind(Number(storyId)).run();
 await env.DB.batch(ids.map(cid=>env.DB.prepare('INSERT OR IGNORE INTO story_categories(story_id,category_id) VALUES(?,?)').bind(Number(storyId),cid)));
}

async function categoryIdsFromBody(env,b){
 const supplied=Array.isArray(b.category_ids)?b.category_ids:(b.category_id?[b.category_id]:[]);
 const ids=[...new Set(supplied.map(Number).filter(n=>Number.isInteger(n)&&n>0))];
 if(!ids.length)throw new Error('اختاري تصنيفًا واحدًا على الأقل');
 const marks=ids.map(()=>'?').join(',');
 const r=await env.DB.prepare(`SELECT id FROM categories WHERE id IN (${marks}) AND is_active=1`).bind(...ids).all();
 if((r.results||[]).length!==ids.length)throw new Error('أحد التصنيفات المختارة غير موجود');
 return ids;
}

// Idempotently promote the opening text of a text novel to its first published chapter.
// This is used on create and catalog reads so older records are repaired as well.
async function ensureTextNovelOpeningChapter(env, storyId, storyText, firstPartTitle){
 const text=String(storyText||'').trim().slice(0,100000);
 if(!text)return false;
 const existing=await env.DB.prepare(
  `SELECT id FROM story_parts WHERE story_id=? AND is_published=1 AND is_side_episode=0
   AND COALESCE(TRIM(content_text),'')<>'' ORDER BY part_number,id LIMIT 1`
 ).bind(Number(storyId)).first();
 if(existing){
  const count=await env.DB.prepare(
   `SELECT COUNT(*) AS n FROM story_parts WHERE story_id=? AND is_published=1 AND is_side_episode=0 AND COALESCE(TRIM(content_text),'')<>''`
  ).bind(Number(storyId)).first();
  await env.DB.prepare('UPDATE stories SET total_episodes=CASE WHEN COALESCE(total_episodes,0)>0 THEN total_episodes ELSE ? END WHERE id=?')
   .bind(Number(count?.n||1),Number(storyId)).run();
  return false;
 }
 await env.DB.prepare(
  `INSERT INTO story_parts(story_id,part_number,title,description,audio_url,image_url,is_side_episode,content_text,is_published)
   VALUES(?,1,?,'','',NULL,0,?,1)`
 ).bind(Number(storyId),String(firstPartTitle||'').trim().slice(0,180)||'الفصل الأول',text).run();
 await env.DB.prepare('UPDATE stories SET total_episodes=CASE WHEN COALESCE(total_episodes,0)>0 THEN total_episodes ELSE 1 END,updated_at=CURRENT_TIMESTAMP WHERE id=?')
  .bind(Number(storyId)).run();
 return true;
}

async function catalog(env){
 // Public catalog reads must stay read-only and fast. Schema/category migrations
 // are handled by admin and maintenance endpoints, not on every app launch.
 const [cats,stories]=await Promise.all([
  env.DB.prepare('SELECT id,name AS title,slug,NULL AS emoji,sort_order,image_url AS image_path FROM categories WHERE is_active=1 ORDER BY sort_order,id').all(),
  env.DB.prepare(`SELECT id,title,description,story_text,first_part_title,category_id,audio_url AS audio_path,video_url AS video_path,CASE WHEN media_type='video' THEN 'video' ELSE story_type END AS story_type,image_url AS image_path,wide_image_url AS wide_image_path,suggested_image_url AS suggested_image_path,total_episodes,status,character_one_name,character_two_name,character_three_name,character_one_image_url AS character_one_image_path,character_two_image_url AS character_two_image_path,character_three_image_url AS character_three_image_path,views,created_at,pending_category_ids,
   EXISTS(SELECT 1 FROM story_parts sp WHERE sp.story_id=stories.id AND sp.is_published=1) AS has_parts
   FROM stories WHERE is_published=1 ORDER BY created_at DESC`).all()
 ]);
 // Legacy text novels stored their opening text in stories.story_text.
 // Promote that text to a real first chapter so it appears in the Episodes tab
 // and is treated as published content instead of Coming Soon.
 const textNovels=(stories.results||[]).filter(story=>String(story.story_type||'audio')==='text' && Number(story.has_parts||0)===0 && String(story.story_text||'').trim());
 // These repairs are independent per novel. Run them concurrently so a catalog
 // with many legacy novels does not pay the sum of every D1 round-trip latency.
 await Promise.all(textNovels.map(async story=>{
  const promoted=await ensureTextNovelOpeningChapter(env,story.id,story.story_text,story.first_part_title);
  if(promoted){story.total_episodes=Math.max(1,Number(story.total_episodes||1));story.has_parts=1;}
  else if(String(story.story_text||'').trim()){
   const valid=await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM story_parts WHERE story_id=? AND is_published=1 AND is_side_episode=0 AND COALESCE(TRIM(content_text),'')<>''`
   ).bind(Number(story.id)).first();
   if(Number(valid?.n||0)>0){story.has_parts=1;if(Number(story.total_episodes||0)<=0)story.total_episodes=Number(valid.n);}
  }
 }));
 const enriched=await attachStoryCategories(env,stories.results||[]);
 return {
  categories:(cats.results||[]).map(c=>({...c,id:String(c.id),emoji:CATEGORIES.find(x=>x.slug===c.slug)?.emoji||'📚'})),
  stories:enriched.map(s=>{
      const hasMainAudio=!!String(s.audio_path||'').trim()||!!String(s.video_path||'').trim();
      const hasEpisodeAudio=Number(s.has_parts||0)===1;
      let desired=s.category_ids.map(String);
      if(!hasMainAudio){
       if(hasEpisodeAudio&&s.pending_category_ids){
        try{const parsed=JSON.parse(s.pending_category_ids);if(Array.isArray(parsed)&&parsed.length)desired=parsed.map(String);}catch(_){}
       }else if(!hasEpisodeAudio){
        const comingSoon=(cats.results||[]).find(c=>c.slug==='coming-soon');
        if(comingSoon)desired=[String(comingSoon.id)];
       }
      }
      // Full novel opening text is already served by the chapter endpoint; do not
      // duplicate it in every catalog response sent to every app launch.
      const {story_text,...catalogStory}=s;
      return {...catalogStory,id:String(s.id),category_id:String(s.category_id),category_ids:desired};
     })
 };
}

// AdMob rewarded SSV verification. Google rotates these public keys; cache in-memory
// for at most 24 hours and verify the original, unmodified query string.
let admobSsvKeysCache=null;
let admobSsvKeysFetchedAt=0;
const ADMOB_SSV_KEYS_URL='https://www.gstatic.com/admob/reward/verifier-keys.json';
// AdMob SSV sends the numeric ad unit ID (the part after the slash), not the full SDK ID.
const DRAMIO_REWARDED_AD_UNIT='2960783714';

function decodeBase64Url(value){
 const normalized=String(value||'').replace(/-/g,'+').replace(/_/g,'/');
 const padded=normalized+'='.repeat((4-normalized.length%4)%4);
 const binary=atob(padded);
 return Uint8Array.from(binary,c=>c.charCodeAt(0));
}
function derEcdsaToRaw(der){
 let i=0;
 if(der[i++]!==0x30)throw new Error('Invalid ECDSA DER sequence');
 let seqLen=der[i++];
 if(seqLen&0x80){const n=seqLen&0x7f;seqLen=0;for(let j=0;j<n;j++)seqLen=(seqLen<<8)|der[i++];}
 if(der[i++]!==0x02)throw new Error('Invalid ECDSA r');
 let rLen=der[i++];let r=der.slice(i,i+rLen);i+=rLen;
 if(der[i++]!==0x02)throw new Error('Invalid ECDSA s');
 let sLen=der[i++];let ss=der.slice(i,i+sLen);
 const trim=x=>{let j=0;while(j<x.length-32&&x[j]===0)j++;x=x.slice(j);if(x.length>32)throw new Error('Invalid ECDSA scalar');const out=new Uint8Array(32);out.set(x,32-x.length);return out;};
 const raw=new Uint8Array(64);raw.set(trim(r),0);raw.set(trim(ss),32);return raw;
}
async function getAdmobSsvKeys(){
 if(admobSsvKeysCache&&Date.now()-admobSsvKeysFetchedAt<23*60*60*1000)return admobSsvKeysCache;
 const response=await fetch(ADMOB_SSV_KEYS_URL,{headers:{'Accept':'application/json'}});
 if(!response.ok)throw new Error('Unable to download AdMob verification keys');
 const data=await response.json();
 if(!Array.isArray(data.keys)||!data.keys.length)throw new Error('AdMob verification keys are empty');
 admobSsvKeysCache=new Map(data.keys.map(k=>[String(k.keyId),k.base64]));
 admobSsvKeysFetchedAt=Date.now();
 return admobSsvKeysCache;
}
async function verifyAdmobSsvRequest(requestUrl){
 const question=requestUrl.indexOf('?');
 if(question<0)throw new Error('Missing SSV query');
 const rawQuery=requestUrl.slice(question+1);
 const marker=rawQuery.lastIndexOf('&signature=');
 if(marker<0||!rawQuery.endsWith('&key_id='+new URL(requestUrl).searchParams.get('key_id')))throw new Error('Invalid SSV parameter order');
 const signedText=rawQuery.slice(0,marker);
 const tail=rawQuery.slice(marker+1);
 const tailParams=new URLSearchParams(tail);
 const signature=tailParams.get('signature');
 const keyId=tailParams.get('key_id');
 if(!signature||!keyId||tailParams.getAll('signature').length!==1||tailParams.getAll('key_id').length!==1)throw new Error('Missing SSV signature or key ID');
 const keys=await getAdmobSsvKeys();
 const keyBase64=keys.get(String(keyId));
 if(!keyBase64)throw new Error('Unknown AdMob key ID');
 const publicKey=await crypto.subtle.importKey('spki',decodeBase64Url(keyBase64),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 const signatureBytes=derEcdsaToRaw(decodeBase64Url(signature));
 return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,signatureBytes,new TextEncoder().encode(signedText));
}

async function resolveEngagementVisitor(env, visitorInput){
 const input=String(visitorInput||'').trim();
 if(!/^[a-zA-Z0-9-]{20,80}$/.test(input))return '';
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links(visitor_id TEXT PRIMARY KEY,account_visitor_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
 const alias=await env.DB.prepare('SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=?').bind(input).first();
 return String(alias?.account_visitor_id||input);
}

async function mergeVisitorData(env, fromVisitor, toVisitor){
 if(!fromVisitor||!toVisitor||fromVisitor===toVisitor)return;
 // Ensure the destination profile exists before transferring the guest profile.
 await env.DB.prepare(`INSERT INTO engagement_profiles(visitor_id,display_name) VALUES(?,'مستخدم Dramio') ON CONFLICT(visitor_id) DO NOTHING`).bind(toVisitor).run();
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS audience_sessions(visitor_id TEXT PRIMARY KEY,session_started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,total_seconds INTEGER NOT NULL DEFAULT 0,app_opens INTEGER NOT NULL DEFAULT 0,last_story_id INTEGER NOT NULL DEFAULT 0,last_episode_id TEXT NOT NULL DEFAULT '',last_event TEXT NOT NULL DEFAULT 'app_open')`).run();
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS audience_events(id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,event_type TEXT NOT NULL,story_id INTEGER NOT NULL DEFAULT 0,episode_id TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS story_analytics_events(id INTEGER PRIMARY KEY AUTOINCREMENT,story_id INTEGER NOT NULL,episode_id TEXT NOT NULL DEFAULT '',visitor_id TEXT NOT NULL DEFAULT '',event_type TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS online_presence(visitor_id TEXT PRIMARY KEY,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
 await env.DB.prepare(`UPDATE engagement_profiles SET xp=xp+COALESCE((
   SELECT MAX(0,guest.xp-COALESCE((
    SELECT SUM(ge.points) FROM engagement_events ge
    WHERE ge.visitor_id=? AND EXISTS(SELECT 1 FROM engagement_events ae WHERE ae.visitor_id=? AND ae.event_key=ge.event_key)
   ),0)) FROM engagement_profiles guest WHERE guest.visitor_id=?
  ),0),
  display_name=CASE
    WHEN display_name IS NULL OR display_name='' OR display_name='مستخدم Dramio'
    THEN COALESCE((SELECT NULLIF(guest.display_name,'مستخدم Dramio') FROM engagement_profiles guest WHERE guest.visitor_id=?),display_name)
    ELSE display_name END,
  avatar_key=CASE
    WHEN avatar_key IS NULL OR avatar_key=''
    THEN COALESCE((SELECT NULLIF(guest.avatar_key,'') FROM engagement_profiles guest WHERE guest.visitor_id=?),avatar_key)
    ELSE avatar_key END,
  last_seen=CURRENT_TIMESTAMP WHERE visitor_id=?`).bind(fromVisitor,toVisitor,fromVisitor,fromVisitor,fromVisitor,toVisitor).run();
 await env.DB.batch([
  env.DB.prepare(`INSERT OR IGNORE INTO engagement_events(visitor_id,event_key,event_type,points,created_at) SELECT ?,event_key,event_type,points,created_at FROM engagement_events WHERE visitor_id=?`).bind(toVisitor,fromVisitor),
  env.DB.prepare('UPDATE admob_ssv_transactions SET visitor_id=? WHERE visitor_id=?').bind(toVisitor,fromVisitor),
  env.DB.prepare('UPDATE comments SET visitor_token=? WHERE visitor_token=?').bind(toVisitor,fromVisitor),
  env.DB.prepare(`INSERT OR IGNORE INTO comment_likes(comment_id,visitor_token,created_at) SELECT comment_id,?,created_at FROM comment_likes WHERE visitor_token=?`).bind(toVisitor,fromVisitor),
  env.DB.prepare(`INSERT OR IGNORE INTO character_votes(story_id,character_id,voter_id,vote,updated_at) SELECT story_id,character_id,?,vote,updated_at FROM character_votes WHERE voter_id=?`).bind(toVisitor,fromVisitor),
  env.DB.prepare(`INSERT OR IGNORE INTO push_devices(visitor_id,fcm_token,updated_at) SELECT ?,fcm_token,updated_at FROM push_devices WHERE visitor_id=?`).bind(toVisitor,fromVisitor),
  env.DB.prepare(`INSERT OR IGNORE INTO story_notification_subscriptions(visitor_id,story_id,fcm_token,enabled,updated_at) SELECT ?,story_id,fcm_token,enabled,updated_at FROM story_notification_subscriptions WHERE visitor_id=?`).bind(toVisitor,fromVisitor),
  env.DB.prepare(`INSERT INTO audience_events(visitor_id,event_type,story_id,episode_id,created_at) SELECT ?,event_type,story_id,episode_id,created_at FROM audience_events WHERE visitor_id=?`).bind(toVisitor,fromVisitor),
  env.DB.prepare(`UPDATE story_analytics_events SET visitor_id=? WHERE visitor_id=?`).bind(toVisitor,fromVisitor)
 ]);
 await env.DB.prepare(`INSERT INTO online_presence(visitor_id,last_seen) SELECT ?,last_seen FROM online_presence WHERE visitor_id=?
  ON CONFLICT(visitor_id) DO UPDATE SET last_seen=MAX(online_presence.last_seen,excluded.last_seen)`).bind(toVisitor,fromVisitor).run();
 await env.DB.prepare(`INSERT INTO audience_sessions(visitor_id,session_started_at,last_seen,total_seconds,app_opens,last_story_id,last_episode_id,last_event)
  SELECT ?,session_started_at,last_seen,total_seconds,app_opens,last_story_id,last_episode_id,last_event FROM audience_sessions WHERE visitor_id=?
  ON CONFLICT(visitor_id) DO UPDATE SET total_seconds=audience_sessions.total_seconds+excluded.total_seconds,
  app_opens=audience_sessions.app_opens+excluded.app_opens,
  last_seen=MAX(audience_sessions.last_seen,excluded.last_seen),
  last_story_id=CASE WHEN excluded.last_seen>=audience_sessions.last_seen THEN excluded.last_story_id ELSE audience_sessions.last_story_id END,
  last_episode_id=CASE WHEN excluded.last_seen>=audience_sessions.last_seen THEN excluded.last_episode_id ELSE audience_sessions.last_episode_id END,
  last_event=CASE WHEN excluded.last_seen>=audience_sessions.last_seen THEN excluded.last_event ELSE audience_sessions.last_event END`).bind(toVisitor,fromVisitor).run();
 await env.DB.batch([
  env.DB.prepare('DELETE FROM comment_likes WHERE visitor_token=?').bind(fromVisitor),
  env.DB.prepare('DELETE FROM character_votes WHERE voter_id=?').bind(fromVisitor),
  env.DB.prepare('DELETE FROM push_devices WHERE visitor_id=?').bind(fromVisitor),
  env.DB.prepare('DELETE FROM story_notification_subscriptions WHERE visitor_id=?').bind(fromVisitor),
  env.DB.prepare('DELETE FROM engagement_profiles WHERE visitor_id=?').bind(fromVisitor),
  env.DB.prepare('DELETE FROM audience_sessions WHERE visitor_id=?').bind(fromVisitor),
  env.DB.prepare('DELETE FROM online_presence WHERE visitor_id=?').bind(fromVisitor),
  env.DB.prepare('UPDATE engagement_identity_links SET account_visitor_id=? WHERE account_visitor_id=?').bind(toVisitor,fromVisitor),
  env.DB.prepare(`INSERT INTO engagement_identity_links(visitor_id,account_visitor_id) VALUES(?,?) ON CONFLICT(visitor_id) DO UPDATE SET account_visitor_id=excluded.account_visitor_id`).bind(fromVisitor,toVisitor)
 ]);
}


// AdMob Reports OAuth helpers. Refresh tokens are encrypted before storage in D1.
const ADMOB_OAUTH_REDIRECT_URI='https://qisas-app-api.layali-7kayat-719.workers.dev/api/admob/oauth/callback';
function bytesToB64(bytes){let binary='';for(const b of new Uint8Array(bytes))binary+=String.fromCharCode(b);return btoa(binary);}
function b64ToBytes(value){return Uint8Array.from(atob(value),c=>c.charCodeAt(0));}
async function admobEncryptionKey(env){
 if(!env.ADMOB_TOKEN_ENCRYPTION_KEY)throw new Error('ADMOB_TOKEN_ENCRYPTION_KEY secret is not configured');
 const raw=b64ToBytes(String(env.ADMOB_TOKEN_ENCRYPTION_KEY).trim());
 if(raw.byteLength!==32)throw new Error('ADMOB_TOKEN_ENCRYPTION_KEY must be a base64-encoded 32-byte key');
 return crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']);
}
async function encryptAdmobRefreshToken(env,token){
 const key=await admobEncryptionKey(env),iv=crypto.getRandomValues(new Uint8Array(12));
 const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(token));
 return bytesToB64(new Uint8Array([...iv,...new Uint8Array(cipher)]));
}
async function decryptAdmobRefreshToken(env,value){
 const bytes=b64ToBytes(value),iv=bytes.slice(0,12),cipher=bytes.slice(12);
 const key=await admobEncryptionKey(env);
 const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,cipher);
 return new TextDecoder().decode(plain);
}
async function ensureAdmobOAuthTable(env){
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admob_oauth_credentials(
  id INTEGER PRIMARY KEY CHECK(id=1),refresh_token_encrypted TEXT NOT NULL,scope TEXT NOT NULL DEFAULT '',updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
 )`).run();
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admob_oauth_states(
  state_hash TEXT PRIMARY KEY,created_at INTEGER NOT NULL
 )`).run();
}
async function sha256Hex(value){
 const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
 return [...new Uint8Array(digest)].map(b=>b.toString(16).padStart(2,'0')).join('');
}
async function admobAccessToken(env){
 const row=await env.DB.prepare('SELECT refresh_token_encrypted FROM admob_oauth_credentials WHERE id=1').first();
 if(!row?.refresh_token_encrypted)throw new Error('AdMob OAuth has not been connected yet');
 const refreshToken=await decryptAdmobRefreshToken(env,row.refresh_token_encrypted);
 const response=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:env.ADMOB_OAUTH_CLIENT_ID,client_secret:env.ADMOB_OAUTH_CLIENT_SECRET,refresh_token:refreshToken,grant_type:'refresh_token'})});
 const data=await response.json().catch(()=>({}));
 if(!response.ok||!data.access_token)throw new Error('Google could not refresh the AdMob access token: '+String(data.error_description||data.error||response.status));
 return data.access_token;
}
function admobCallbackPage(message,success=false){
 const safe=String(message).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 return new Response(`<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dramio AdMob</title><body style="font-family:Arial,sans-serif;background:#111;color:#fff;padding:32px"><main style="max-width:560px;margin:10vh auto;background:#202020;padding:24px;border-radius:16px"><h2>${success?'تم الربط':'تعذر إكمال الربط'}</h2><p>${safe}</p><p>يمكنك إغلاق هذه الصفحة والعودة إلى Dramio.</p></main></body></html>`,{status:success?200:400,headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'}});
}


async function ensureCharacterCommentSchema(env){
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_comment_replies(
  comment_id INTEGER PRIMARY KEY,reply_comment_id INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
 )`).run();
 await env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_reply_requests(
  comment_id INTEGER PRIMARY KEY,story_id INTEGER NOT NULL,character_key TEXT NOT NULL,character_name TEXT NOT NULL,
  character_avatar TEXT NOT NULL DEFAULT 'dramio-default',status TEXT NOT NULL DEFAULT 'pending',
  reply_comment_id INTEGER,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,replied_at TEXT
 )`).run();
 const cols=await env.DB.prepare('PRAGMA table_info(comments)').all();
 const names=new Set((cols.results||[]).map(x=>String(x.name)));
 if(!names.has('is_character'))await env.DB.prepare('ALTER TABLE comments ADD COLUMN is_character INTEGER NOT NULL DEFAULT 0').run();
 if(!names.has('character_key'))await env.DB.prepare("ALTER TABLE comments ADD COLUMN character_key TEXT NOT NULL DEFAULT ''").run();
}

function characterAvatarUrl(raw,host){
 const value=String(raw||'').trim();
 if(!value)return 'dramio-default';
 if(/^https?:\/\//i.test(value))return value;
 return 'https://'+host+'/media/'+value.replace(/^\/+/, '').replace(/^media\//, '');
}

async function queueCharacterReplyRequest(env,req,{storyId,commentId,commentText}){
 await ensureCharacterCommentSchema(env);
 const story=await env.DB.prepare(`SELECT id,title,character_one_name,character_two_name,character_three_name,
  character_one_image_url,character_two_image_url,character_three_image_url
  FROM stories WHERE id=? AND is_published=1`).bind(storyId).first();
 if(!story)return null;
 const chars=[
  {key:'character_one',name:String(story.character_one_name||'').trim(),image:story.character_one_image_url},
  {key:'character_two',name:String(story.character_two_name||'').trim(),image:story.character_two_image_url},
  {key:'character_three',name:String(story.character_three_name||'').trim(),image:story.character_three_image_url}
 ].filter(x=>x.name);
 const text=String(commentText||'');
 const character=chars.find(x=>new RegExp('(^|\\s)@'+x.name.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'(?=$|[\\s.,!?،؛])','i').test(text));
 if(!character)return null;
 const host=new URL(req.url).host;
 const avatar=characterAvatarUrl(character.image,host);
 await env.DB.prepare(`INSERT OR IGNORE INTO character_reply_requests(comment_id,story_id,character_key,character_name,character_avatar,status)
  VALUES(?,?,?,?,?,'pending')`).bind(commentId,storyId,character.key,character.name,avatar).run();
 return {queued:true,character_name:character.name,character_key:character.key,avatar};
}



export default {
 async fetch(req,env,ctx){
  const origin=req.headers.get('Origin');

  if(!validOrigin(origin)){
   return json({error:'Origin not allowed'},403);
  }

  if(req.method==='OPTIONS'){
   return new Response(null,{
    status:204,
    headers:corsHeaders(origin)
   });
  }

  const u=new URL(req.url);
  const p=u.pathname;

  try{

   // Exchange a currently valid Google ID token for a 30-day Dramio admin session.
   // Only the configured administrator can create a session; only its SHA-256 hash is stored.
   if(p==='/api/admin/session'&&req.method==='POST'){
    const authorization=req.headers.get('Authorization')||'';
    const googleToken=authorization.startsWith('Bearer ')?authorization.slice(7).trim():'';
    if(!(await verifyAdminGoogleToken(googleToken)))return respond(req,{error:'Google admin authentication expired or is not authorized'},401);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_sessions (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked_at INTEGER
    )`).run();
    const now=Math.floor(Date.now()/1000);
    await env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at < ? OR revoked_at IS NOT NULL').bind(now).run();
    const sessionToken='dramio_admin_'+b64url(crypto.getRandomValues(new Uint8Array(32)));
    const tokenHash=await sha256Hex(sessionToken);
    await env.DB.prepare('INSERT INTO admin_sessions(id,token_hash,created_at,expires_at) VALUES(?,?,?,?)')
     .bind(crypto.randomUUID(),tokenHash,now,now+ADMIN_SESSION_SECONDS).run();
    return respond(req,{session_token:sessionToken,expires_at:now+ADMIN_SESSION_SECONDS,expires_in:ADMIN_SESSION_SECONDS});
   }

   // Start the AdMob OAuth consent flow. Call with a valid Dramio admin session.
   if(p==='/api/admin/admob/oauth/start'&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    if(!env.ADMOB_OAUTH_CLIENT_ID||!env.ADMOB_OAUTH_CLIENT_SECRET)return respond(req,{error:'AdMob OAuth client secrets are not configured'},503);
    await ensureAdmobOAuthTable(env);
    const state=b64url(crypto.getRandomValues(new Uint8Array(32)));
    const stateHash=await sha256Hex(state);
    await env.DB.prepare('DELETE FROM admob_oauth_states WHERE created_at < ?').bind(Math.floor(Date.now()/1000)-900).run();
    await env.DB.prepare('INSERT INTO admob_oauth_states(state_hash,created_at) VALUES(?,?)').bind(stateHash,Math.floor(Date.now()/1000)).run();
    const params=new URLSearchParams({client_id:env.ADMOB_OAUTH_CLIENT_ID,redirect_uri:ADMOB_OAUTH_REDIRECT_URI,response_type:'code',scope:'https://www.googleapis.com/auth/admob.report',access_type:'offline',prompt:'consent',include_granted_scopes:'true',state});
    return respond(req,{authorization_url:'https://accounts.google.com/o/oauth2/v2/auth?'+params.toString(),redirect_uri:ADMOB_OAUTH_REDIRECT_URI,scope:'https://www.googleapis.com/auth/admob.report'});
   }

   // Google redirects here after consent. The one-time, short-lived state prevents CSRF.
   if(p==='/api/admob/oauth/callback'&&req.method==='GET'){
    const code=u.searchParams.get('code')||'',state=u.searchParams.get('state')||'',oauthError=u.searchParams.get('error')||'';
    if(oauthError)return admobCallbackPage('رفضت Google منح الصلاحية: '+oauthError,false);
    if(!code||!state)return admobCallbackPage('بيانات العودة من Google غير مكتملة.',false);
    if(!env.ADMOB_OAUTH_CLIENT_ID||!env.ADMOB_OAUTH_CLIENT_SECRET||!env.ADMOB_TOKEN_ENCRYPTION_KEY)return admobCallbackPage('إعدادات OAuth أو مفتاح التشفير غير مكتملة في Cloudflare.',false);
    await ensureAdmobOAuthTable(env);
    const stateHash=await sha256Hex(state);
    const saved=await env.DB.prepare('SELECT created_at FROM admob_oauth_states WHERE state_hash=?').bind(stateHash).first();
    await env.DB.prepare('DELETE FROM admob_oauth_states WHERE state_hash=?').bind(stateHash).run();
    if(!saved||Math.floor(Date.now()/1000)-Number(saved.created_at)>900)return admobCallbackPage('انتهت صلاحية جلسة الربط. ابدأ الربط من جديد من لوحة الإدارة.',false);
    const tokenResponse=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({code,client_id:env.ADMOB_OAUTH_CLIENT_ID,client_secret:env.ADMOB_OAUTH_CLIENT_SECRET,redirect_uri:ADMOB_OAUTH_REDIRECT_URI,grant_type:'authorization_code'})});
    const tokenData=await tokenResponse.json().catch(()=>({}));
    if(!tokenResponse.ok||!tokenData.refresh_token)return admobCallbackPage('لم تُرجع Google رمز تحديث. أعد المحاولة مع منح الصلاحية للحساب الصحيح. التفاصيل: '+String(tokenData.error_description||tokenData.error||tokenResponse.status),false);
    const encrypted=await encryptAdmobRefreshToken(env,tokenData.refresh_token);
    await env.DB.prepare(`INSERT INTO admob_oauth_credentials(id,refresh_token_encrypted,scope,updated_at) VALUES(1,?,?,CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET refresh_token_encrypted=excluded.refresh_token_encrypted,scope=excluded.scope,updated_at=CURRENT_TIMESTAMP`).bind(encrypted,String(tokenData.scope||'')).run();
    return admobCallbackPage('تم حفظ اتصال AdMob بأمان. لم يتم تشغيل الإعلانات.',true);
   }

   // Read the AdMob account-level network report. The report is not attributed to individual stories.
   if(p==='/api/admin/admob/report'&&req.method==='GET'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    if(!env.ADMOB_PUBLISHER_ID)return respond(req,{error:'ADMOB_PUBLISHER_ID is not configured'},503);
    await ensureAdmobOAuthTable(env);
    const accessToken=await admobAccessToken(env);
    const dateParam=(value)=>{const m=/^(\d{4})-(\d{2})-(\d{2})$/.exec(String(value||''));if(!m)throw new Error('Dates must use YYYY-MM-DD');return {year:Number(m[1]),month:Number(m[2]),day:Number(m[3])};};
    const end=new Date(),start=new Date();start.setUTCDate(start.getUTCDate()-29);
    const iso=d=>d.toISOString().slice(0,10);
    const startDate=dateParam(u.searchParams.get('start_date')||iso(start));
    const endDate=dateParam(u.searchParams.get('end_date')||iso(end));
    const startKey=Date.UTC(startDate.year,startDate.month-1,startDate.day),endKey=Date.UTC(endDate.year,endDate.month-1,endDate.day);
    if(startKey>endKey)return respond(req,{error:'start_date must be on or before end_date'},400);
    const reportSpec={date_range:{start_date:startDate,end_date:endDate},dimensions:['DATE','APP','AD_UNIT'],metrics:['ESTIMATED_EARNINGS','IMPRESSIONS','CLICKS','MATCHED_REQUESTS','OBSERVED_ECPM'],localization_settings:{currency_code:'USD',language_code:'en-US'}};
    const reportResponse=await fetch(`https://admob.googleapis.com/v1/accounts/${encodeURIComponent(env.ADMOB_PUBLISHER_ID)}/networkReport:generate`,{method:'POST',headers:{Authorization:`Bearer ${accessToken}`,'Content-Type':'application/json'},body:JSON.stringify({report_spec:reportSpec})});
    const reportText=await reportResponse.text();
    if(!reportResponse.ok)return respond(req,{error:'AdMob report request failed',status:reportResponse.status,details:reportText.slice(0,1800)},502);
    let rows;
    try{rows=JSON.parse(reportText)}catch(_){
     // AdMob may return a newline-delimited stream of JSON objects rather than one JSON array.
     rows=reportText.trim().split(/\r?\n/).filter(Boolean).map(line=>JSON.parse(line));
    }
    return respond(req,{success:true,start_date:u.searchParams.get('start_date')||iso(start),end_date:u.searchParams.get('end_date')||iso(end),currency:'USD',dimensions:reportSpec.dimensions,metrics:reportSpec.metrics,report:rows,story_level_revenue_available:false,note:'هذا تقرير AdMob على مستوى التطبيق/الوحدة الإعلانية، وليس توزيعاً موثوقاً للإيراد حسب القصة.'});
   }

   if(p==='/api/online'&&req.method==='POST'){
    const b=await req.json().catch(()=>({}));
    const visitorInput=String(b.visitor_id||'');
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'Invalid visitor'},400);
    const visitor=await resolveEngagementVisitor(env,visitorInput);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS online_presence(visitor_id TEXT PRIMARY KEY,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS audience_sessions(
      visitor_id TEXT PRIMARY KEY,session_started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,total_seconds INTEGER NOT NULL DEFAULT 0,
      app_opens INTEGER NOT NULL DEFAULT 0,last_story_id INTEGER NOT NULL DEFAULT 0,
      last_episode_id TEXT NOT NULL DEFAULT '',last_event TEXT NOT NULL DEFAULT 'app_open')`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS audience_events(
      id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,event_type TEXT NOT NULL,
      story_id INTEGER NOT NULL DEFAULT 0,episode_id TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'زائر',avatar_key TEXT NOT NULL DEFAULT '',xp INTEGER NOT NULL DEFAULT 0,is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare(`ALTER TABLE engagement_profiles ADD COLUMN country TEXT NOT NULL DEFAULT ''`).run().catch(()=>{});
    const countryCode=String(req.cf?.country||'').toUpperCase().slice(0,2);
    await env.DB.prepare(`INSERT OR IGNORE INTO engagement_profiles(visitor_id,display_name,last_seen,country) VALUES(?,'زائر',CURRENT_TIMESTAMP,?)`).bind(visitor,countryCode).run();
    if(countryCode) await env.DB.prepare(`UPDATE engagement_profiles SET country=?,last_seen=CURRENT_TIMESTAMP WHERE visitor_id=?`).bind(countryCode,visitor).run();
    const previous=await env.DB.prepare('SELECT last_seen,session_started_at FROM audience_sessions WHERE visitor_id=?').bind(visitor).first();
    const isNewSession=!previous || (Date.now()-Date.parse(String(previous.last_seen).replace(' ','T')+'Z'))>5*60*1000;
    const delta=previous?Math.max(0,Math.min(120,Math.floor((Date.now()-Date.parse(String(previous.last_seen).replace(' ','T')+'Z'))/1000))):0;
    await env.DB.prepare(`INSERT INTO audience_sessions(visitor_id,session_started_at,last_seen,total_seconds,app_opens,last_event)
      VALUES(?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,0,1,'app_open')
      ON CONFLICT(visitor_id) DO UPDATE SET
      session_started_at=CASE WHEN ?=1 THEN CURRENT_TIMESTAMP ELSE audience_sessions.session_started_at END,
      last_seen=CURRENT_TIMESTAMP,total_seconds=audience_sessions.total_seconds+?,
      app_opens=audience_sessions.app_opens+CASE WHEN ?=1 THEN 1 ELSE 0 END,
      last_event=CASE WHEN ?=1 THEN 'app_return' ELSE audience_sessions.last_event END`).bind(visitor,isNewSession?1:0,delta,isNewSession?1:0,isNewSession?1:0).run();
    await env.DB.prepare(`INSERT INTO online_presence(visitor_id,last_seen) VALUES(?,CURRENT_TIMESTAMP) ON CONFLICT(visitor_id) DO UPDATE SET last_seen=CURRENT_TIMESTAMP`).bind(visitor).run();
    await env.DB.prepare(`UPDATE engagement_profiles SET last_seen=CURRENT_TIMESTAMP WHERE visitor_id=?`).bind(visitor).run().catch(()=>{});
    if(isNewSession){await env.DB.prepare(`INSERT INTO audience_events(visitor_id,event_type) VALUES(?,?)`).bind(visitor,previous?'app_return':'app_open').run().catch(()=>{});}
    await env.DB.prepare(`DELETE FROM online_presence WHERE last_seen < datetime('now','-10 minutes')`).run();
    const count=await env.DB.prepare(`SELECT COUNT(*) AS n FROM online_presence WHERE last_seen >= datetime('now','-2 minutes')`).first();
    return respond(req,{online:Number(count?.n||0),session_started:isNewSession});
   }

   // AdMob calls this endpoint directly after a rewarded ad is completed.
   // Never grant XP from the Android client callback; only this signed callback can do so.
   if(p==='/api/admob/ssv'&&req.method==='GET'){
    // Safe SSV diagnostics: never log user_id, transaction_id, signature, or full callback URL.
    console.info('AdMob SSV received',{method:req.method,hasOrigin:Boolean(origin)});
    try{
     const validSignature=await verifyAdmobSsvRequest(req.url);
     if(!validSignature){
      console.warn('AdMob SSV rejected: invalid signature');
      return new Response('Invalid signature',{status:403});
     }
     console.info('AdMob SSV signature verified');
     const q=u.searchParams;
     const visitorInput=String(q.get('user_id')||'').trim();
     const transactionId=String(q.get('transaction_id')||'').trim();
     const adUnitRaw=String(q.get('ad_unit')||'').trim();
     const adUnit=adUnitRaw.includes('/')?adUnitRaw.split('/').pop():adUnitRaw;
     const rewardAmount=Number(q.get('reward_amount'));
     const rewardItem=String(q.get('reward_item')||'').trim();
     console.info('AdMob SSV parameters received',{
      hasUserId:Boolean(visitorInput),transactionIdPresent:Boolean(transactionId),
      adUnitMatches:adUnit===DRAMIO_REWARDED_AD_UNIT,rewardAmount,rewardItem
     });
     if(!transactionId||transactionId.length>160||
        adUnit!==DRAMIO_REWARDED_AD_UNIT||rewardAmount!==10||rewardItem!=='XP'){
      console.error('AdMob SSV reward parameters rejected',{
       hasUserId:Boolean(visitorInput),transactionIdValid:Boolean(transactionId&&transactionId.length<=160),
       adUnitMatches:adUnit===DRAMIO_REWARDED_AD_UNIT,rewardAmount,rewardItem
      });
      return new Response('Invalid reward parameters',{status:400});
     }
     // AdMob's URL verification form makes user_id optional. Accept a valid
     // signed callback without a user ID, but never grant XP without an owner.
     if(!visitorInput){
      console.warn('AdMob SSV accepted but no user_id; XP not assigned');
      return new Response('OK - no user_id; no reward assigned',{status:200});
     }
     if(!/^[a-zA-Z0-9._-]{1,128}$/.test(visitorInput)){
      console.error('AdMob SSV user_id format rejected');
      return new Response('Invalid user_id',{status:400});
     }
     await env.DB.batch([
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(
       visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'مستخدم Dramio',
       avatar_key TEXT NOT NULL DEFAULT '',xp INTEGER NOT NULL DEFAULT 0,
       is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS admob_ssv_transactions(
       transaction_id TEXT PRIMARY KEY,visitor_id TEXT NOT NULL,reward_amount INTEGER NOT NULL,
       reward_item TEXT NOT NULL,applied INTEGER NOT NULL DEFAULT 0,
       created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links(
       visitor_id TEXT PRIMARY KEY,account_visitor_id TEXT NOT NULL,
       created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_reward_likes(transaction_id TEXT PRIMARY KEY,visitor_id TEXT NOT NULL,story_id INTEGER NOT NULL,character_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS side_episode_unlocks(visitor_id TEXT NOT NULL,story_id INTEGER NOT NULL,part_id INTEGER NOT NULL,transaction_id TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(visitor_id,part_id))`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS admob_reward_claims(nonce TEXT PRIMARY KEY,transaction_id TEXT NOT NULL UNIQUE,visitor_id TEXT NOT NULL,reward_kind TEXT NOT NULL,story_id INTEGER NOT NULL,target_key TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`)
     ]);
     await ensureCategories(env);
     const alias=await env.DB.prepare('SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=?').bind(visitorInput).first();
     const visitor=String(alias?.account_visitor_id||visitorInput);
     const customData=String(q.get('custom_data')||'').trim();
     if(customData){
      const pieces=customData.split(',');
      const kind=pieces[0],storyId=Number(pieces[1]),targetKey=String(pieces[2]||''),nonce=String(pieces[3]||'');
      if(!['like','side'].includes(kind)||!Number.isInteger(storyId)||storyId<=0||! /^[A-Za-z0-9_-]{12,32}$/.test(nonce))return new Response('Invalid custom reward data',{status:400});
      if(kind==='like'&&!['character_one','character_two','character_three'].includes(targetKey))return new Response('Invalid character key',{status:400});
      if(kind==='side'&&!/^\d{1,12}$/.test(targetKey))return new Response('Invalid side episode',{status:400});
      const existingClaim=await env.DB.prepare('SELECT transaction_id FROM admob_reward_claims WHERE nonce=?').bind(nonce).first();
      if(existingClaim)return new Response('OK',{status:200,headers:{'Cache-Control':'no-store','Content-Type':'text/plain; charset=utf-8'}});
      if(kind==='like'){
       const character=await env.DB.prepare(`SELECT 1 AS ok FROM stories WHERE id=? AND is_published=1 AND ${targetKey}_name<>''`).bind(storyId).first();
       if(!character)return new Response('Character not found',{status:404});
       await env.DB.batch([
        env.DB.prepare(`INSERT OR IGNORE INTO admob_reward_claims(nonce,transaction_id,visitor_id,reward_kind,story_id,target_key) VALUES(?,?,?,?,?,?)`).bind(nonce,transactionId,visitor,kind,storyId,targetKey),
        env.DB.prepare(`INSERT OR IGNORE INTO character_reward_likes(transaction_id,visitor_id,story_id,character_id) VALUES(?,?,?,?)`).bind(transactionId,visitor,storyId,targetKey)
       ]);
      }else{
       const part=await env.DB.prepare('SELECT id FROM story_parts WHERE id=? AND story_id=? AND is_side_episode=1 AND is_published=1').bind(Number(targetKey),storyId).first();
       if(!part)return new Response('Side episode not found',{status:404});
       await env.DB.batch([
        env.DB.prepare(`INSERT OR IGNORE INTO admob_reward_claims(nonce,transaction_id,visitor_id,reward_kind,story_id,target_key) VALUES(?,?,?,?,?,?)`).bind(nonce,transactionId,visitor,kind,storyId,targetKey),
        env.DB.prepare(`INSERT OR IGNORE INTO side_episode_unlocks(visitor_id,story_id,part_id,transaction_id) VALUES(?,?,?,?)`).bind(visitor,storyId,Number(targetKey),transactionId)
       ]);
      }
      return new Response('OK',{status:200,headers:{'Cache-Control':'no-store','Content-Type':'text/plain; charset=utf-8'}});
     }
     console.info('AdMob SSV user_id format accepted');
     const batchResult=await env.DB.batch([
      env.DB.prepare(`INSERT INTO engagement_profiles(visitor_id,display_name) VALUES(?,'مستخدم Dramio')
       ON CONFLICT(visitor_id) DO NOTHING`).bind(visitor),
      env.DB.prepare(`INSERT OR IGNORE INTO admob_ssv_transactions(transaction_id,visitor_id,reward_amount,reward_item)
       VALUES(?,?,?,?)`).bind(transactionId,visitor,rewardAmount,rewardItem),
      env.DB.prepare(`UPDATE engagement_profiles SET xp=xp+10,last_seen=CURRENT_TIMESTAMP
       WHERE visitor_id=? AND EXISTS(
        SELECT 1 FROM admob_ssv_transactions WHERE transaction_id=? AND visitor_id=? AND applied=0
       )`).bind(visitor,transactionId,visitor),
      env.DB.prepare(`UPDATE admob_ssv_transactions SET applied=1
       WHERE transaction_id=? AND visitor_id=? AND applied=0`).bind(transactionId,visitor)
     ]);
     const appliedRow=await env.DB.prepare('SELECT applied FROM admob_ssv_transactions WHERE transaction_id=?').bind(transactionId).first();
     console.info('AdMob SSV database processing completed',{
      transactionApplied:appliedRow?.applied===1,
      batchStatements:batchResult?.length||0
     });
     return new Response('OK',{status:200,headers:{'Cache-Control':'no-store','Content-Type':'text/plain; charset=utf-8'}});
    }catch(error){
     console.error('AdMob SSV verification failed:',error?.message||error);
     return new Response('SSV verification failed',{status:500});
    }
   }

   if(p==='/api/app-update'&&req.method==='GET'){
    return respond(req,{
     minimum_version:29,
     latest_version:23,
     force_update:true,
     update_message:'يتوفر إصدار جديد من Dramio يحتوي على تحسينات وإصلاحات مهمة. يرجى تحديث التطبيق للاستمرار في الاستخدام.',
     update_url:'https://play.google.com/store/apps/details?id=ap4221554.cyq'
    });
   }

   if(p==='/'&&req.method==='GET'){
    return respond(req,{
     name:'قصص وروايات صوتية',
     status:'online',
     health:'/api/health'
    });
   }

   // Google Sign-In: verify the ID token with Google's tokeninfo endpoint,
   // then create/update the account in the existing Cloudflare D1 database.
   if(p==='/api/auth/google'&&req.method==='POST'){
    const body=await req.json();
    const idToken=String(body.id_token||'').trim();
    const displayName=String(body.display_name||'').trim().slice(0,40);
    if(!idToken||displayName.length<2){
     return respond(req,{error:'رمز Google واسم مستخدم صحيح مطلوبان'},400);
    }
    // TEMPORARY DIAGNOSTICS: never log or return the ID token, email, or Google subject.
    // Google documents tokeninfo as a debugging endpoint; replace with local JWKS
    // signature verification before treating this as a final production design.
    const tokenInfoResponse=await fetch('https://oauth2.googleapis.com/tokeninfo?id_token='+encodeURIComponent(idToken));
    if(!tokenInfoResponse.ok){
     return respond(req,{
      error:'تعذر التحقق من رمز Google',
      diagnostic:{stage:'google_tokeninfo',google_http_status:tokenInfoResponse.status}
     },401);
    }
    let tokenInfo;
    try { tokenInfo=await tokenInfoResponse.json(); }
    catch (_) {
     return respond(req,{error:'تعذر قراءة استجابة Google',diagnostic:{stage:'google_tokeninfo_json'}},502);
    }
    const expectedAudience='329604815492-em2u177fg9u5k7jmje1kojvgbfb8b1ff.apps.googleusercontent.com';
    const validIssuer=['accounts.google.com','https://accounts.google.com'].includes(String(tokenInfo.iss||''));
    const validAudience=String(tokenInfo.aud||'')===expectedAudience;
    const validExpiry=Number(tokenInfo.exp)>Math.floor(Date.now()/1000);
    const validEmail=Boolean(tokenInfo.email)&&String(tokenInfo.email_verified)==='true';
    const validSubject=Boolean(tokenInfo.sub);
    if(!validIssuer||!validAudience||!validExpiry||!validEmail||!validSubject){
     return respond(req,{
      error:'تعذر التحقق من هوية حساب Google',
      diagnostic:{
       stage:'google_claim_validation',
       checks:{issuer:validIssuer,audience:validAudience,expiry:validExpiry,email_verified:validEmail,subject:validSubject},
       received:{issuer:String(tokenInfo.iss||''),audience:String(tokenInfo.aud||''),authorized_party:String(tokenInfo.azp||'')},
       expected_audience:expectedAudience
      }
     },401);
    }
    await env.DB.batch([
     env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      google_sub TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      avatar_key TEXT NOT NULL DEFAULT 'dramio-default',
      preferred_gender TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
     )`),
     env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(
      visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'مستخدم Dramio',
      avatar_key TEXT NOT NULL DEFAULT '',xp INTEGER NOT NULL DEFAULT 0,
      is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
     )`),
     env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_events(
      visitor_id TEXT NOT NULL,event_key TEXT NOT NULL,event_type TEXT NOT NULL,
      points INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(visitor_id,event_key)
     )`),
     env.DB.prepare(`CREATE TABLE IF NOT EXISTS admob_ssv_transactions(
      transaction_id TEXT PRIMARY KEY,visitor_id TEXT NOT NULL,reward_amount INTEGER NOT NULL,
      reward_item TEXT NOT NULL,applied INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
     )`),
     env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links(
      visitor_id TEXT PRIMARY KEY,account_visitor_id TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
     )`),
     env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_google_links(
      google_sub TEXT PRIMARY KEY,visitor_id TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
     )`),
     env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_engagement_google_visitor ON engagement_google_links(visitor_id)`)
    ]);
    const userColumns=await env.DB.prepare('PRAGMA table_info(users)').all();
    if(!(userColumns.results||[]).some(column=>String(column.name)==='preferred_gender')){
     await env.DB.prepare("ALTER TABLE users ADD COLUMN preferred_gender TEXT NOT NULL DEFAULT ''").run();
    }
    await env.DB.prepare(`INSERT INTO users(google_sub,email,display_name)
     VALUES(?,?,?) ON CONFLICT(google_sub) DO UPDATE SET
     email=excluded.email, display_name=excluded.display_name,
     updated_at=CURRENT_TIMESTAMP`).bind(String(tokenInfo.sub),String(tokenInfo.email).toLowerCase(),displayName).run();
    const user=await env.DB.prepare(`SELECT google_sub,email,display_name,avatar_key,preferred_gender,created_at
     FROM users WHERE google_sub=?`).bind(String(tokenInfo.sub)).first();

    // Keep a device's existing Dramio identity. A Google subject is linked to that
    // identity; if this Google account was already used on another device, merge
    // the current device data into its existing canonical identity instead.
    const suppliedVisitorId=String(body.visitor_id||'').trim();
    if(suppliedVisitorId && !/^[a-zA-Z0-9-]{20,80}$/.test(suppliedVisitorId)){
     return respond(req,{error:'معرّف الزائر غير صالح'},400);
    }
    const linkedGoogle=await env.DB.prepare('SELECT visitor_id FROM engagement_google_links WHERE google_sub=?').bind(String(tokenInfo.sub)).first();
    const currentVisitorId=suppliedVisitorId ? await resolveEngagementVisitor(env,suppliedVisitorId) : '';
    const legacyAccountVisitorId='g-'+String(tokenInfo.sub);
    const legacyProfile=await env.DB.prepare('SELECT visitor_id FROM engagement_profiles WHERE visitor_id=?').bind(legacyAccountVisitorId).first();
    const accountVisitorId=String(linkedGoogle?.visitor_id||(legacyProfile?legacyAccountVisitorId:'')||currentVisitorId||legacyAccountVisitorId);
    await env.DB.prepare(`INSERT INTO engagement_profiles(visitor_id,display_name) VALUES(?,?)
     ON CONFLICT(visitor_id) DO UPDATE SET
      display_name=CASE WHEN engagement_profiles.display_name='مستخدم Dramio' THEN excluded.display_name ELSE engagement_profiles.display_name END,
      last_seen=CURRENT_TIMESTAMP`).bind(accountVisitorId,displayName).run();
    if(currentVisitorId && currentVisitorId!==accountVisitorId){
     await mergeVisitorData(env,currentVisitorId,accountVisitorId);
    }
    await env.DB.prepare(`INSERT INTO engagement_google_links(google_sub,visitor_id) VALUES(?,?)
     ON CONFLICT(google_sub) DO NOTHING`).bind(String(tokenInfo.sub),accountVisitorId).run();
    const accountProfile=await env.DB.prepare('SELECT visitor_id,display_name,avatar_key,xp FROM engagement_profiles WHERE visitor_id=?').bind(accountVisitorId).first();
    const profile={...(accountProfile||{}),avatar_url:accountProfile?.avatar_key ? `${new URL(req.url).origin}/media/${accountProfile.avatar_key}` : ''};
    await sendPushToVisitor(env,accountVisitorId,'welcome','أهلاً بك في Dramio 👋','سعداء بعودتك! اكتشف القصص والحلقات الجديدة التي تناسب ذوقك.')
     .catch(error=>console.error('Welcome push skipped:',error?.message||error));
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS user_notifications(
      id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'welcome',sender_name TEXT NOT NULL DEFAULT 'Dramio',
      sender_avatar TEXT NOT NULL DEFAULT 'app',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare(`INSERT INTO user_notifications(visitor_id,title,body,type,sender_name,sender_avatar)
      VALUES(?,? ,?,'welcome','Dramio','app')`).bind(accountVisitorId,'أهلاً بك في Dramio 👋','سعداء بعودتك! اكتشف القصص والحلقات الجديدة التي تناسب ذوقك.').run();
    return respond(req,{success:true,user,profile,visitor_id:accountVisitorId,xp:Number(accountProfile?.xp||0)});
   }

   // Save the user's preferred grammatical form, used only for AI character replies.
   if(p==='/api/profile/addressing'&&req.method==='POST'){
    const b=await req.json().catch(()=>({}));
    const visitorInput=String(b.visitor_id||'').trim();
    const preferredGender=String(b.preferred_gender||'').trim();
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'معرّف المستخدم غير صالح'},400);
    if(!['male','female'].includes(preferredGender))return respond(req,{error:'يرجى اختيار ذكر أو أنثى'},400);
    const visitor=await resolveEngagementVisitor(env,visitorInput);
    const link=await env.DB.prepare('SELECT google_sub FROM engagement_google_links WHERE visitor_id=?').bind(visitor).first();
    if(!link?.google_sub)return respond(req,{error:'يجب تسجيل الدخول لحفظ هذا الاختيار على حسابك'},401);
    const columns=await env.DB.prepare('PRAGMA table_info(users)').all();
    if(!(columns.results||[]).some(column=>String(column.name)==='preferred_gender')){
     await env.DB.prepare("ALTER TABLE users ADD COLUMN preferred_gender TEXT NOT NULL DEFAULT ''").run();
    }
    const result=await env.DB.prepare(`UPDATE users SET preferred_gender=?,updated_at=CURRENT_TIMESTAMP WHERE google_sub=?`)
     .bind(preferredGender,String(link.google_sub)).run();
    if(!Number(result.meta?.changes||0))return respond(req,{error:'تعذر حفظ الاختيار في الحساب'},500);
    return respond(req,{success:true,preferred_gender:preferredGender});
   }

   if(p==='/api/profile/get'&&req.method==='GET'){
     const visitorInput=String(u.searchParams.get('visitor_id')||'').trim();
     if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'معرّف المستخدم غير صالح'},400);
     const visitor=await resolveEngagementVisitor(env,visitorInput);
     const profile=await env.DB.prepare('SELECT visitor_id,display_name,avatar_key,xp FROM engagement_profiles WHERE visitor_id=?').bind(visitor).first();
     if(!profile)return respond(req,{profile:null});
     return respond(req,{profile:{...profile,avatar_url:profile.avatar_key ? `${u.origin}/media/${profile.avatar_key}` : ''}});
    }

    if(p==='/api/profile/avatar'&&req.method==='POST'){
    const visitor=String(u.searchParams.get('visitor_id')||'').trim();
    const type=req.headers.get('Content-Type')||'';
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitor))return respond(req,{error:'معرّف المستخدم غير صالح'},400);
    if(!['image/jpeg','image/png','image/webp'].includes(type))return respond(req,{error:'صيغة الصورة غير مدعومة'},415);
    const bytes=await req.arrayBuffer();
    if(bytes.byteLength<1||bytes.byteLength>5*1024*1024)return respond(req,{error:'حجم الصورة يجب ألا يتجاوز 5 ميغابايت'},413);
    const ext=type==='image/jpeg'?'jpg':type==='image/png'?'png':'webp';
    const key=`images/avatars/${visitor}.${ext}`;
    await env.MEDIA.put(key,bytes,{httpMetadata:{contentType:type,cacheControl:'public, max-age=86400'}});
    return respond(req,{success:true,key});
   }

   // Public profile update: persist the display name and avatar in D1 immediately,
   // so every device sees the same profile without waiting for the next XP event.
   if(p==='/api/profile/update'&&req.method==='POST'){
    const b=await req.json().catch(()=>({}));
    const visitorInput=String(b.visitor_id||'').trim();
    const displayName=String(b.display_name||'').replace(/[<>\u0000-\u001F]/g,'').trim().slice(0,40);
    const avatarKey=String(b.avatar_key||'').trim();
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'معرّف المستخدم غير صالح'},400);
    if(!displayName)return respond(req,{error:'يرجى كتابة اسم صالح'},400);
    const visitor=await resolveEngagementVisitor(env,visitorInput);
    if(!visitor)return respond(req,{error:'تعذر تحديد حساب المستخدم'},400);
    let safeAvatar='';
    if(avatarKey){
     const match=avatarKey.match(/^images\/avatars\/([a-zA-Z0-9-]{20,80})\.(jpg|png|webp)$/);
     if(!match||![visitorInput,visitor].includes(match[1]))return respond(req,{error:'الصورة لا تخص هذا الحساب'},400);
     const object=await env.MEDIA.head(avatarKey);
     if(!object)return respond(req,{error:'لم يتم العثور على الصورة المرفوعة'},404);
     safeAvatar=avatarKey;
    }
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(
      visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'مستخدم Dramio',
      avatar_key TEXT NOT NULL DEFAULT '',xp INTEGER NOT NULL DEFAULT 0,
      is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    // Ensure the profile row exists, then explicitly update the canonical visitor row.
    // Keeping INSERT and UPDATE separate makes the intended name write unambiguous.
    await env.DB.prepare(`INSERT OR IGNORE INTO engagement_profiles
      (visitor_id,display_name,avatar_key) VALUES(?,?,?)`)
      .bind(visitor,displayName,safeAvatar).run();
    const updateResult=await env.DB.prepare(`UPDATE engagement_profiles
      SET display_name=?,
          avatar_key=CASE WHEN ?<>'' THEN ? ELSE avatar_key END,
          last_seen=CURRENT_TIMESTAMP
      WHERE visitor_id=?`)
      .bind(displayName,safeAvatar,safeAvatar,visitor).run();
    if(!Number(updateResult.meta?.changes||0)){
      return respond(req,{error:'لم يتم تحديث الملف الشخصي في قاعدة البيانات'},500);
    }
    const profile=await env.DB.prepare('SELECT visitor_id,display_name,avatar_key,xp FROM engagement_profiles WHERE visitor_id=?').bind(visitor).first();
    if(!profile || profile.display_name!==displayName){
      return respond(req,{error:'تعذر تأكيد حفظ الاسم الجديد'},500);
    }
    return respond(req,{success:true,profile});
   }

   if(p==='/api/notifications/register'&&req.method==='POST'){
    const b=await req.json().catch(()=>({}));
    const visitor=String(b.visitor_id||'').trim().slice(0,100);
    const token=String(b.fcm_token||'').trim().slice(0,4096);
    const previousToken=String(b.previous_fcm_token||'').trim().slice(0,4096);
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitor)||!token)return respond(req,{error:'بيانات الجهاز غير مكتملة'},400);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS push_devices(
      id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,fcm_token TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(visitor_id,fcm_token)
    )`).run();
    // If Firebase rotated this installation's token, carry its story subscriptions
    // forward before removing the obsolete token. Other devices remain untouched.
    if(previousToken && previousToken!==token){
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS story_notification_subscriptions(
        id INTEGER PRIMARY KEY AUTOINCREMENT, visitor_id TEXT NOT NULL, story_id INTEGER NOT NULL,
        fcm_token TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(visitor_id,story_id,fcm_token)
      )`).run();
      await env.DB.prepare(`INSERT INTO story_notification_subscriptions(visitor_id,story_id,fcm_token,enabled,updated_at)
        SELECT visitor_id,story_id,?,enabled,CURRENT_TIMESTAMP FROM story_notification_subscriptions
        WHERE visitor_id=? AND fcm_token=?
        ON CONFLICT(visitor_id,story_id,fcm_token) DO UPDATE SET enabled=excluded.enabled,updated_at=CURRENT_TIMESTAMP`)
        .bind(token,visitor,previousToken).run();
      await env.DB.prepare('DELETE FROM story_notification_subscriptions WHERE visitor_id=? AND fcm_token=?')
        .bind(visitor,previousToken).run();
      await env.DB.prepare('DELETE FROM push_devices WHERE visitor_id=? AND fcm_token=?')
        .bind(visitor,previousToken).run();
    }
    await env.DB.prepare(`INSERT INTO push_devices(visitor_id,fcm_token) VALUES(?,?)
      ON CONFLICT(visitor_id,fcm_token) DO UPDATE SET updated_at=CURRENT_TIMESTAMP`).bind(visitor,token).run();
    return respond(req,{success:true,token_refreshed:!!(previousToken && previousToken!==token)});
   }

   if(p==='/api/notifications/subscribe'&&req.method==='POST'){
    const b=await req.json();
    const visitor=String(b.visitor_id||'').trim().slice(0,100);
    const storyId=Number(b.story_id);
    const token=String(b.fcm_token||'').trim().slice(0,4096);
    if(!visitor||!Number.isInteger(storyId)||storyId<1||!token)return respond(req,{error:'بيانات الاشتراك غير مكتملة'},400);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS story_notification_subscriptions(
      id INTEGER PRIMARY KEY AUTOINCREMENT, visitor_id TEXT NOT NULL, story_id INTEGER NOT NULL,
      fcm_token TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(visitor_id,story_id,fcm_token)
    )`).run();
    if(b.enabled===false){
      await env.DB.prepare('UPDATE story_notification_subscriptions SET enabled=0,updated_at=CURRENT_TIMESTAMP WHERE visitor_id=? AND story_id=? AND fcm_token=?').bind(visitor,storyId,token).run();
    }else{
      const story=await env.DB.prepare('SELECT id FROM stories WHERE id=? AND is_published=1').bind(storyId).first();
      if(!story)return respond(req,{error:'القصة غير موجودة'},404);
      await env.DB.prepare(`INSERT INTO story_notification_subscriptions(visitor_id,story_id,fcm_token,enabled)
        VALUES(?,?,?,1) ON CONFLICT(visitor_id,story_id,fcm_token) DO UPDATE SET enabled=1,updated_at=CURRENT_TIMESTAMP`).bind(visitor,storyId,token).run();
    }
    return respond(req,{success:true,enabled:b.enabled!==false});
   }

// Gamification: server-side XP awards with idempotent event keys.
   if(p==='/api/xp/award'&&req.method==='POST'){
    const b=await req.json().catch(()=>({}));
    const visitorInput=String(b.visitor_id||'').trim();
    const displayName=String(b.display_name||'مستخدم Dramio').trim().slice(0,40)||'مستخدم Dramio';
    const avatarKey=String(b.avatar_key||'').trim();
    const event=String(b.event||'');
    const eventKey=String(b.event_key||'').trim().slice(0,160);
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput)||!eventKey)return respond(req,{error:'بيانات التفاعل غير صالحة'},400);
    const visitor=await resolveEngagementVisitor(env,visitorInput);
    if(event==='rewarded_ad')return respond(req,{error:'مكافآت الإعلانات تُعتمد عبر تحقق AdMob SSV فقط'},403);
    const rewards={daily_login:10,episode_complete:15,comment:5};
    const points=rewards[event];
    if(!points)return respond(req,{error:'نوع النشاط غير مدعوم'},400);
    if(event==='daily_login'&&!/^daily:\d{4}-\d{2}-\d{2}$/.test(eventKey))return respond(req,{error:'مفتاح اليوم غير صالح'},400);
    if(event==='comment'&&!/^comment:\d{4}-\d{2}-\d{2}$/.test(eventKey))return respond(req,{error:'مفتاح التعليق غير صالح'},400);
    if(event==='episode_complete'){
      const match=eventKey.match(/^episode:(\d+):(.+)$/);
      if(!match)return respond(req,{error:'الحلقة غير صالحة'},400);
      const storyId=Number(match[1]), episodeId=String(match[2]);
      const story=await env.DB.prepare('SELECT id FROM stories WHERE id=? AND is_published=1').bind(storyId).first();
      if(!story)return respond(req,{error:'القصة غير موجودة'},404);
      if(episodeId!==`main-${storyId}`){
       const part=await env.DB.prepare('SELECT id FROM story_parts WHERE id=? AND story_id=? AND is_published=1').bind(Number(episodeId),storyId).first();
       if(!part)return respond(req,{error:'الحلقة غير موجودة'},404);
      }
    }
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(
      visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'مستخدم Dramio',
      avatar_key TEXT NOT NULL DEFAULT '',xp INTEGER NOT NULL DEFAULT 0,
      is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_events(
      visitor_id TEXT NOT NULL,event_key TEXT NOT NULL,event_type TEXT NOT NULL,
      points INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(visitor_id,event_key)
    )`).run();
    const safeAvatar=/^images\/avatars\/[a-zA-Z0-9._-]+$/.test(avatarKey)?avatarKey:'';
    // XP events must never overwrite a profile name already chosen by the user.
    // The profile editor (/api/profile/update) is the authoritative source for names.
    await env.DB.prepare(`INSERT INTO engagement_profiles(visitor_id,display_name,avatar_key)
      VALUES(?,?,?) ON CONFLICT(visitor_id) DO UPDATE SET
      display_name=CASE
        WHEN engagement_profiles.display_name IS NULL OR engagement_profiles.display_name=''
          OR engagement_profiles.display_name='مستخدم Dramio'
          THEN excluded.display_name
        ELSE engagement_profiles.display_name END,
      avatar_key=CASE WHEN excluded.avatar_key<>'' THEN excluded.avatar_key ELSE engagement_profiles.avatar_key END,
      last_seen=CURRENT_TIMESTAMP`).bind(visitor,displayName,safeAvatar).run();
    const exists=await env.DB.prepare('SELECT points FROM engagement_events WHERE visitor_id=? AND event_key=?').bind(visitor,eventKey).first();
    let awarded=0;
    if(!exists){
      await env.DB.prepare('INSERT INTO engagement_events(visitor_id,event_key,event_type,points) VALUES(?,?,?,?)').bind(visitor,eventKey,event,points).run();
      await env.DB.prepare('UPDATE engagement_profiles SET xp=xp+? WHERE visitor_id=?').bind(points,visitor).run();
      awarded=points;
    }
    const profile=await env.DB.prepare('SELECT xp FROM engagement_profiles WHERE visitor_id=?').bind(visitor).first();
    return respond(req,{success:true,awarded,xp:Number(profile?.xp||0)});
   }

   if(p==='/api/xp/leaderboard'&&req.method==='GET'){
    const visitorInput=String(u.searchParams.get('visitor_id')||'').trim();
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'معرّف المستخدم غير صالح'},400);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links(
      visitor_id TEXT PRIMARY KEY,account_visitor_id TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    const visitorAlias=await env.DB.prepare('SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=?').bind(visitorInput).first();
    const visitor=String(visitorAlias?.account_visitor_id||visitorInput);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(
      visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'مستخدم Dramio',
      avatar_key TEXT NOT NULL DEFAULT '',xp INTEGER NOT NULL DEFAULT 0,
      is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    // A profile may have been created by rewarded-ad SSV before its display
    // name was synchronized. Keep the XP balance readable independently of
    // the public leaderboard filter, and recover a public name/avatar from
    // the visitor's latest comment when the profile row is still default.
    const ranked=await env.DB.prepare(`WITH public_profiles AS (
      SELECT ep.visitor_id,
        COALESCE(NULLIF(NULLIF(ep.display_name,''),'مستخدم Dramio'),(
          SELECT NULLIF(NULLIF(c.display_name,''),'مستخدم Dramio') FROM comments c
          WHERE c.visitor_token=ep.visitor_id ORDER BY c.created_at DESC,c.id DESC LIMIT 1
        ),'مستخدم Dramio') AS public_name,
        COALESCE(NULLIF(ep.avatar_key,''),(
          SELECT NULLIF(NULLIF(c.avatar,''),'dramio-default') FROM comments c
          WHERE c.visitor_token=ep.visitor_id ORDER BY c.created_at DESC,c.id DESC LIMIT 1
        ),'') AS public_avatar,
        ep.xp,ep.is_member,ep.last_seen
      FROM engagement_profiles ep
    )
    SELECT visitor_id,public_name AS display_name,public_avatar AS avatar_key,xp,is_member,
      ROW_NUMBER() OVER(ORDER BY xp DESC,last_seen ASC) AS rank
    FROM public_profiles
    WHERE public_name<>'مستخدم Dramio' AND public_name<>'زائر'
    ORDER BY xp DESC,last_seen ASC LIMIT 100`).all();
    const mine=await env.DB.prepare(`SELECT visitor_id,display_name,avatar_key,xp,is_member
      FROM engagement_profiles WHERE visitor_id=?`).bind(visitor).first();
    const users=(ranked.results||[]).map(row=>({...row,xp:Number(row.xp||0),rank:Number(row.rank||0),is_me:row.visitor_id===visitor}));
    const me=users.find(row=>row.visitor_id===visitor);
    if(mine && !me && mine.display_name && mine.display_name!=='مستخدم Dramio'){
      users.push({...mine,xp:Number(mine.xp||0),rank:0,is_me:true});
    }
    return respond(req,{users,my_xp:Number(mine?.xp||0),my_rank:Number(me?.rank||0)});
   }

   if(p==='/api/health'&&req.method==='GET'){
    const r=await env.DB.prepare(
     "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    ).all();

    return respond(req,{
     success:true,
     message:'API is connected',
     database:'connected',
     tables:(r.results||[]).map(x=>x.name),
     storage:'binding configured'
    });
   }

   if(p==='/api/catalog'&&req.method==='GET'){
    return respond(req,await catalog(env));
   }

   // Latest updates are published episodes, not demo stories. The original
   // story audio is episode 1; story_parts part_number 1 is episode 2.
   if(p==='/api/latest-updates'&&req.method==='GET'){
    await ensureCategories(env);
    const r=await env.DB.prepare(`
      SELECT story_id,episode_id,story_title,category_title,image_path,video_path,episode_title,episode_number,
        side_episode_number,is_side_episode,total_episodes,published_at,story_type
      FROM (
        SELECT s.id AS story_id,'main-' || s.id AS episode_id,s.title AS story_title,s.first_part_title AS episode_title,
          COALESCE((SELECT GROUP_CONCAT(c.name,' · ') FROM story_categories sc JOIN categories c ON c.id=sc.category_id WHERE sc.story_id=s.id),c.name,'') AS category_title,
          NULLIF(TRIM(s.image_url),'') AS image_path,s.video_url AS video_path,1 AS episode_number,0 AS side_episode_number,
          0 AS is_side_episode,s.total_episodes AS total_episodes,s.created_at AS published_at,CASE WHEN s.media_type='video' THEN 'video' ELSE s.story_type END AS story_type
        FROM stories s LEFT JOIN categories c ON c.id=s.category_id
        WHERE s.is_published=1 AND (COALESCE(s.audio_url,'')<>'' OR COALESCE(s.video_url,'')<>'')
        UNION ALL
        SELECT s.id AS story_id,CAST(sp.id AS TEXT) AS episode_id,s.title AS story_title,sp.title AS episode_title,
          COALESCE((SELECT GROUP_CONCAT(c.name,' · ') FROM story_categories sc JOIN categories c ON c.id=sc.category_id WHERE sc.story_id=s.id),c.name,'') AS category_title,
          COALESCE(NULLIF(TRIM(sp.image_url),''),NULLIF(TRIM(s.image_url),'')) AS image_path,sp.video_url AS video_path,
          CASE WHEN sp.is_side_episode=1 THEN s.total_episodes + ROW_NUMBER() OVER (PARTITION BY sp.story_id,sp.is_side_episode ORDER BY sp.part_number,sp.id)
               WHEN s.story_type='text' THEN sp.part_number ELSE sp.part_number+1 END AS episode_number,
          CASE WHEN sp.is_side_episode=1 THEN ROW_NUMBER() OVER (PARTITION BY sp.story_id,sp.is_side_episode ORDER BY sp.part_number,sp.id) ELSE 0 END AS side_episode_number,
          sp.is_side_episode AS is_side_episode,s.total_episodes AS total_episodes,
          sp.created_at AS published_at,CASE WHEN s.media_type='video' THEN 'video' ELSE s.story_type END AS story_type
        FROM story_parts sp JOIN stories s ON s.id=sp.story_id
        LEFT JOIN categories c ON c.id=s.category_id
        WHERE s.is_published=1 AND sp.is_published=1
          AND (COALESCE(sp.audio_url,'')<>'' OR COALESCE(sp.video_url,'')<>'' OR COALESCE(TRIM(sp.content_text),'')<>'')
      )
      ORDER BY published_at DESC,story_id DESC,episode_number DESC LIMIT 30
    `).all();
    return respond(req,{updates:(r.results||[]).map(x=>({...x,story_id:String(x.story_id),episode_id:String(x.episode_id||''),episode_number:Number(x.episode_number||1),side_episode_number:Number(x.side_episode_number||0),is_side_episode:Number(x.is_side_episode||0)===1,total_episodes:Number(x.total_episodes||0)}))});
   }
   // Cloudflare D1 shared votes for story characters (one vote per visitor/character).
   if(p==='/api/character-votes'&&req.method==='GET'){
    await ensureCategories(env);
    await env.DB.batch([
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_votes (
        story_id TEXT NOT NULL,
        character_id TEXT NOT NULL,
        voter_id TEXT NOT NULL,
        vote INTEGER NOT NULL CHECK (vote IN (-1, 1)),
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (story_id, character_id, voter_id)
      )`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_reward_likes (
        transaction_id TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, story_id INTEGER NOT NULL,
        character_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links (
        visitor_id TEXT PRIMARY KEY, account_visitor_id TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`)
    ]);
    // Keep compatibility with databases created by earlier app versions.
    const voteColumns=await env.DB.prepare('PRAGMA table_info(character_votes)').all();
    const voteColumnNames=new Set((voteColumns.results||[]).map(c=>String(c.name)));
    if(voteColumnNames.has('character_key')&&!voteColumnNames.has('character_id'))
      await env.DB.prepare('ALTER TABLE character_votes RENAME COLUMN character_key TO character_id').run();
    if(voteColumnNames.has('visitor_token')&&!voteColumnNames.has('voter_id'))
      await env.DB.prepare('ALTER TABLE character_votes RENAME COLUMN visitor_token TO voter_id').run();
    const visitorInput=String(u.searchParams.get('visitor_id')||'');
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'معرّف الزائر غير صالح'},400);
    const alias=await env.DB.prepare('SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=?').bind(visitorInput).first();
    const visitor=String(alias?.account_visitor_id||visitorInput);
    const r=await env.DB.prepare(`WITH character_keys AS (
      SELECT story_id,character_id FROM character_votes
      UNION
      SELECT story_id,character_id FROM character_reward_likes
    ), vote_totals AS (
      SELECT story_id,character_id,
        SUM(CASE WHEN vote=1 THEN 1 ELSE 0 END) AS normal_likes,
        SUM(CASE WHEN vote=-1 THEN 1 ELSE 0 END) AS dislikes,
        MAX(CASE WHEN voter_id=? THEN vote ELSE 0 END) AS my_vote
      FROM character_votes GROUP BY story_id,character_id
    ), reward_totals AS (
      SELECT story_id,character_id,COUNT(*) AS reward_likes
      FROM character_reward_likes GROUP BY story_id,character_id
    )
    SELECT k.story_id,k.character_id AS character_key,
      COALESCE(v.normal_likes,0)+COALESCE(r.reward_likes,0) AS likes,
      COALESCE(v.dislikes,0) AS dislikes,COALESCE(v.my_vote,0) AS my_vote
    FROM character_keys k
    LEFT JOIN vote_totals v ON v.story_id=k.story_id AND v.character_id=k.character_id
    LEFT JOIN reward_totals r ON r.story_id=k.story_id AND r.character_id=k.character_id`).bind(visitor).all();
    return respond(req,{votes:(r.results||[]).map(v=>({...v,story_id:String(v.story_id),likes:Number(v.likes||0),dislikes:Number(v.dislikes||0),my_vote:Number(v.my_vote||0)}))});
   }

   if(p==='/api/character-vote'&&req.method==='POST'){
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_votes (
      story_id TEXT NOT NULL,
      character_id TEXT NOT NULL,
      voter_id TEXT NOT NULL,
      vote INTEGER NOT NULL CHECK (vote IN (-1, 1)),
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (story_id, character_id, voter_id)
    )`).run();
    await env.DB.batch([
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_reward_likes (
        transaction_id TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, story_id INTEGER NOT NULL,
        character_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links (
        visitor_id TEXT PRIMARY KEY, account_visitor_id TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`)
    ]);
    // Auto-upgrade legacy D1 column names from the first public migration.
    const voteColumns=await env.DB.prepare('PRAGMA table_info(character_votes)').all();
    const voteColumnNames=new Set((voteColumns.results||[]).map(c=>String(c.name)));
    if(voteColumnNames.has('character_key')&&!voteColumnNames.has('character_id'))
      await env.DB.prepare('ALTER TABLE character_votes RENAME COLUMN character_key TO character_id').run();
    if(voteColumnNames.has('visitor_token')&&!voteColumnNames.has('voter_id'))
      await env.DB.prepare('ALTER TABLE character_votes RENAME COLUMN visitor_token TO voter_id').run();
    const b=await req.json().catch(()=>({}));
    const sid=Number(b.story_id), characterKey=String(b.character_key||''), visitorInput=String(b.visitor_id||''), requested=Number(b.vote);
    if(!Number.isInteger(sid)||sid<=0)return respond(req,{error:'القصة غير صالحة'},400);
    if(!['character_one','character_two','character_three'].includes(characterKey))return respond(req,{error:'الشخصية غير صالحة'},400);
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'معرّف الزائر غير صالح'},400);
    const alias=await env.DB.prepare('SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=?').bind(visitorInput).first();
    const token=String(alias?.account_visitor_id||visitorInput);
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(token))return respond(req,{error:'معرّف الزائر غير صالح'},400);
    if(![-1,0,1].includes(requested))return respond(req,{error:'نوع التصويت غير صالح'},400);
    const story=await env.DB.prepare(`SELECT id,${characterKey}_name AS character_name FROM stories WHERE id=? AND is_published=1`).bind(sid).first();
    if(!story||!String(story.character_name||'').trim())return respond(req,{error:'الشخصية غير موجودة'},404);
    const existing=await env.DB.prepare('SELECT vote FROM character_votes WHERE story_id=? AND character_id=? AND voter_id=?').bind(String(sid),characterKey,token).first();
    let vote=requested;
    if(requested===0||(existing&&Number(existing.vote)===requested)){
      await env.DB.prepare('DELETE FROM character_votes WHERE story_id=? AND character_id=? AND voter_id=?').bind(String(sid),characterKey,token).run();
      vote=0;
    }else{
      await env.DB.prepare(`INSERT INTO character_votes(story_id,character_id,voter_id,vote,updated_at) VALUES(?,?,?,?,CURRENT_TIMESTAMP)
        ON CONFLICT(story_id,character_id,voter_id) DO UPDATE SET vote=excluded.vote,updated_at=CURRENT_TIMESTAMP`).bind(String(sid),characterKey,token,requested).run();
    }
    const counts=await env.DB.prepare(`SELECT
      (SELECT COUNT(*) FROM character_votes WHERE story_id=? AND character_id=? AND vote=1) +
      (SELECT COUNT(*) FROM character_reward_likes WHERE story_id=? AND character_id=?) AS likes,
      (SELECT COUNT(*) FROM character_votes WHERE story_id=? AND character_id=? AND vote=-1) AS dislikes`)
      .bind(String(sid),characterKey,sid,characterKey,String(sid),characterKey).first();
    return respond(req,{success:true,story_id:String(sid),character_key:characterKey,likes:Number(counts?.likes||0),dislikes:Number(counts?.dislikes||0),my_vote:vote});
   }

   // Public comments for anonymous visitors. A persistent visitor token grants
   // ownership of that visitor's own comments without requiring an account.
   if(/^\/api\/story\/\d+\/comments$/.test(p)&&req.method==='GET'){
    const sid=Number(p.split('/')[3]);
    await ensureCharacterCommentSchema(env);
    const story=await env.DB.prepare('SELECT id FROM stories WHERE id=? AND is_published=1').bind(sid).first();
    if(!story)return respond(req,{error:'القصة غير موجودة'},404);
    const visitor=String(req.headers.get('X-Visitor-ID')||'');
    // Resolve each comment's current public identity from D1, not from the
    // stale name/photo copied into the comment when it was first posted.
    const r=await env.DB.prepare(`SELECT c.id,c.story_id,c.parent_id,
      COALESCE(NULLIF(NULLIF(p.display_name,''),'مستخدم Dramio'),NULLIF(c.display_name,''),'زائر') AS display_name,
      CASE WHEN p.avatar_key IS NOT NULL AND p.avatar_key<>''
        THEN 'https://'||?||'/media/'||p.avatar_key ELSE c.avatar END AS avatar,
      c.content,c.likes_count,c.created_at,c.updated_at,c.is_character,c.character_key,
      CASE WHEN c.visitor_token=? THEN 1 ELSE 0 END AS is_mine,
      EXISTS(SELECT 1 FROM comment_likes l WHERE l.comment_id=c.id AND l.visitor_token=?) AS liked_by_me
      FROM comments c
      LEFT JOIN engagement_profiles p ON p.visitor_id=COALESCE(
        (SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=c.visitor_token LIMIT 1),
        c.visitor_token)
      WHERE c.story_id=? ORDER BY c.created_at ASC,c.id ASC LIMIT 1000`)
      .bind(new URL(req.url).host,visitor,visitor,sid).all();
    return respond(req,{comments:(r.results||[]).map(c=>({...c,id:String(c.id),story_id:String(c.story_id),parent_id:c.parent_id==null?null:String(c.parent_id),likes_count:Number(c.likes_count||0),is_character:Number(c.is_character)===1,is_mine:Number(c.is_mine)===1,liked_by_me:Number(c.liked_by_me)===1}))});
   }

   if(/^\/api\/story\/\d+\/comments$/.test(p)&&req.method==='POST'){
    const sid=Number(p.split('/')[3]);
    const b=await req.json().catch(()=>({}));
    const token=String(b.visitor_id||'');
    const content=String(b.content||'').trim();
    const submittedName=String(b.display_name||'زائر').trim().slice(0,40)||'زائر';
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(
      visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'مستخدم Dramio',
      avatar_key TEXT NOT NULL DEFAULT '',xp INTEGER NOT NULL DEFAULT 0,
      is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links(
      visitor_id TEXT PRIMARY KEY,account_visitor_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    const profile=await env.DB.prepare(`SELECT display_name,avatar_key FROM engagement_profiles WHERE visitor_id=COALESCE(
      (SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=? LIMIT 1),?)`).bind(token,token).first();
    const savedProfileName=String(profile?.display_name||'').trim();
    const displayName=String(savedProfileName && savedProfileName!=='مستخدم Dramio' ? savedProfileName : submittedName).trim().slice(0,40)||'زائر';
    const avatar=profile?.avatar_key ? `https://${new URL(req.url).host}/media/${profile.avatar_key}` : String(b.avatar||'dramio-default').slice(0,500);
    const parentId=b.parent_id==null||b.parent_id===''?null:Number(b.parent_id);
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(token))return respond(req,{error:'تعذر التحقق من هوية الزائر. حدّث الصفحة وحاول مجددًا.'},400);
    if(content.length<1||content.length>1000)return respond(req,{error:'اكتب تعليقًا من 1 إلى 1000 حرف.'},400);
    const story=await env.DB.prepare('SELECT id FROM stories WHERE id=? AND is_published=1').bind(sid).first();
    if(!story)return respond(req,{error:'القصة غير موجودة'},404);
    if(parentId!==null){
     const parent=await env.DB.prepare('SELECT id FROM comments WHERE id=? AND story_id=?').bind(parentId,sid).first();
     if(!parent)return respond(req,{error:'التعليق المراد الرد عليه غير موجود'},404);
    }
    await ensureCharacterCommentSchema(env);
    const r=await env.DB.prepare('INSERT INTO comments(story_id,parent_id,visitor_token,display_name,avatar,content) VALUES(?,?,?,?,?,?)')
     .bind(sid,parentId,token,displayName,avatar,content).run();
    let characterReply=null;
    {
     const commentId=Number(r.meta?.last_row_id||0);
     try{ characterReply=await queueCharacterReplyRequest(env,req,{storyId:sid,commentId,commentText:content}); }
     catch(error){ console.error('CHARACTER_REPLY_QUEUE_FAILED',JSON.stringify({storyId:String(sid),commentId:String(commentId),message:String(error?.message||error).slice(0,240)})); }
    }
    if(parentId!==null){
     try{
      const storyTitle=await env.DB.prepare('SELECT title FROM stories WHERE id=?').bind(sid).first();
      await notifyCommentReply(env,parentId,sid,String(storyTitle?.title||'Dramio'),content,displayName);
     }catch(error){console.error('Comment reply notification delivery failed',error);}
    }
    return respond(req,{success:true,id:String(r.meta?.last_row_id||''),parent_id:parentId===null?null:String(parentId),display_name:displayName,avatar,content,likes_count:0,created_at:new Date().toISOString(),character_reply:characterReply },201);
   }

   if(/^\/api\/comment\/\d+$/.test(p)&&['PUT','DELETE'].includes(req.method)){
    const cid=Number(p.split('/')[3]);
    const b=await req.json().catch(()=>({}));
    const token=String(b.visitor_id||'');
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(token))return respond(req,{error:'تعذر التحقق من ملكية التعليق'},400);
    const existing=await env.DB.prepare('SELECT id FROM comments WHERE id=? AND visitor_token=?').bind(cid,token).first();
    if(!existing)return respond(req,{error:'يمكنك تعديل أو حذف تعليقاتك فقط'},403);
    if(req.method==='DELETE'){
     await env.DB.prepare('DELETE FROM comments WHERE id=?').bind(cid).run();
     return respond(req,{success:true});
    }
    const content=String(b.content||'').trim();
    if(content.length<1||content.length>1000)return respond(req,{error:'اكتب تعليقًا من 1 إلى 1000 حرف.'},400);
    await env.DB.prepare('UPDATE comments SET content=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND visitor_token=?').bind(content,cid,token).run();
    return respond(req,{success:true,content});
   }

   if(/^\/api\/comment\/\d+\/like$/.test(p)&&req.method==='POST'){
    const cid=Number(p.split('/')[3]);
    const b=await req.json().catch(()=>({}));
    const token=String(b.visitor_id||'');
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(token))return respond(req,{error:'تعذر التحقق من هوية الزائر'},400);
    const comment=await env.DB.prepare('SELECT id FROM comments WHERE id=?').bind(cid).first();
    if(!comment)return respond(req,{error:'التعليق غير موجود'},404);
    const liked=await env.DB.prepare('SELECT comment_id FROM comment_likes WHERE comment_id=? AND visitor_token=?').bind(cid,token).first();
    if(liked)await env.DB.prepare('DELETE FROM comment_likes WHERE comment_id=? AND visitor_token=?').bind(cid,token).run();
    else await env.DB.prepare('INSERT OR IGNORE INTO comment_likes(comment_id,visitor_token) VALUES(?,?)').bind(cid,token).run();
    const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM comment_likes WHERE comment_id=?').bind(cid).first();
    await env.DB.prepare('UPDATE comments SET likes_count=? WHERE id=?').bind(Number(count?.n||0),cid).run();
    return respond(req,{success:true,liked:!liked,likes_count:Number(count?.n||0)});
   }



   if(p==='/api/admin/character-replies'&&req.method==='GET'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await ensureCharacterCommentSchema(env);
    const rows=await env.DB.prepare(`SELECT q.comment_id,q.story_id,q.character_key,q.character_name,q.character_avatar,q.status,q.created_at,
      s.title AS story_title,c.content AS comment_content,c.display_name AS commenter_name,c.avatar AS commenter_avatar
      FROM character_reply_requests q JOIN comments c ON c.id=q.comment_id JOIN stories s ON s.id=q.story_id
      WHERE q.status='pending' ORDER BY q.created_at ASC LIMIT 300`).all();
    return respond(req,{requests:(rows.results||[]).map(x=>({...x,comment_id:String(x.comment_id),story_id:String(x.story_id)}))});
   }
   if(p==='/api/admin/character-replies'&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await ensureCharacterCommentSchema(env);
    const b=await req.json().catch(()=>({}));
    const commentId=Number(b.comment_id||0),content=String(b.content||'').trim();
    if(!Number.isInteger(commentId)||commentId<1||!content||content.length>1000)return respond(req,{error:'اكتبي رداً من 1 إلى 1000 حرف'},400);
    const task=await env.DB.prepare(`SELECT * FROM character_reply_requests WHERE comment_id=? AND status='pending'`).bind(commentId).first();
    if(!task)return respond(req,{error:'تم الرد على هذا الطلب مسبقاً أو لم يعد موجوداً'},409);
    const parent=await env.DB.prepare('SELECT id,story_id FROM comments WHERE id=?').bind(commentId).first();
    if(!parent)return respond(req,{error:'التعليق الأصلي غير موجود'},404);
    const insert=await env.DB.prepare(`INSERT INTO comments(story_id,parent_id,visitor_token,display_name,avatar,content,is_character,character_key)
      VALUES(?,?,? ,?,?,?,1,?)`).bind(task.story_id,commentId,'dramio-character-'+task.character_key,task.character_name,task.character_avatar,content,task.character_key).run();
    const replyId=Number(insert.meta?.last_row_id||0);
    if(!replyId)return respond(req,{error:'تعذر حفظ الرد'},500);
    const updated=await env.DB.prepare(`UPDATE character_reply_requests SET status='replied',reply_comment_id=?,replied_at=CURRENT_TIMESTAMP
      WHERE comment_id=? AND status='pending'`).bind(replyId,commentId).run();
    if(Number(updated.meta?.changes||0)!==1){await env.DB.prepare('DELETE FROM comments WHERE id=?').bind(replyId).run();return respond(req,{error:'تمت معالجة الطلب من جلسة أخرى'},409);}
    await env.DB.prepare('INSERT OR REPLACE INTO character_comment_replies(comment_id,reply_comment_id) VALUES(?,?)').bind(commentId,replyId).run();
    const story=await env.DB.prepare('SELECT title FROM stories WHERE id=?').bind(task.story_id).first();
    try{await notifyCommentReply(env,commentId,task.story_id,String(story?.title||'Dramio'),content,task.character_name,{characterReply:true,senderAvatar:task.character_avatar||'app'});}catch(error){console.error('CHARACTER_REPLY_NOTIFY_FAILED',String(error?.message||error));}
    return respond(req,{success:true,reply_id:String(replyId),character_name:task.character_name});
   }

   // Admin broadcasts are persisted so the app can show an in-app inbox.
   if(p==='/api/admin/notifications'&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    const b=await req.json().catch(()=>({}));
    const title=String(b.title||'').trim().slice(0,120);
    const body=String(b.body||'').trim().slice(0,1200);
    const type=String(b.type||'general').trim().slice(0,40);
    const storyId=Number(b.story_id||0);
    if(!title||!body)return respond(req,{error:'العنوان والرسالة مطلوبان'},400);
    if(type==='story_interest'&&(!Number.isInteger(storyId)||storyId<1))return respond(req,{error:'اختاري قصة لإرسال الإشعار إلى متابعيها'},400);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_notifications(
      id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,body TEXT NOT NULL,type TEXT NOT NULL DEFAULT 'general',
      sender_name TEXT NOT NULL DEFAULT 'Dramio',sender_avatar TEXT NOT NULL DEFAULT 'app',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    let notificationId=null;
    if(type!=='story_interest'){
     const r=await env.DB.prepare(`INSERT INTO app_notifications(title,body,type,sender_name,sender_avatar)
      VALUES(?,?,?,'Dramio','app')`).bind(title,body,type).run();
     notificationId=r.meta?.last_row_id||null;
    }
    let push={sent:0};
    try{
     if(type==='story_interest'){
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS story_notification_subscriptions(
       id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,story_id INTEGER NOT NULL,
       fcm_token TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,
       updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(visitor_id,story_id,fcm_token))`).run();
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS user_notifications(
       id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
       type TEXT NOT NULL DEFAULT 'welcome',sender_name TEXT NOT NULL DEFAULT 'Dramio',
       sender_avatar TEXT NOT NULL DEFAULT 'app',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
      const userNotificationColumns=await env.DB.prepare('PRAGMA table_info(user_notifications)').all();
      for(const column of ['story_id','comment_id'])if(!(userNotificationColumns.results||[]).some(c=>c.name===column))await env.DB.prepare(`ALTER TABLE user_notifications ADD COLUMN ${column} TEXT`).run();
      await env.DB.prepare(`INSERT INTO user_notifications(visitor_id,title,body,type,sender_name,sender_avatar,story_id)
       SELECT DISTINCT visitor_id,?,?,'story_interest','Dramio','app',?
       FROM story_notification_subscriptions WHERE story_id=? AND enabled=1`).bind(title,body,String(storyId),storyId).run();
      push=await sendPushToStorySubscribers(env,storyId,title,body);
     }else{
      push=await sendPushToAll(env,title,body,type);
     }
    }catch(error){console.error('Admin push failed:',error?.message||error);}
    return respond(req,{success:true,id:notificationId,push_sent:push.sent,target:type==='story_interest'?'story_subscribers':'all'});
   }
   if(p==='/api/notifications/feed'&&req.method==='GET'){
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_notifications(
      id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,body TEXT NOT NULL,type TEXT NOT NULL DEFAULT 'general',
      sender_name TEXT NOT NULL DEFAULT 'Dramio',sender_avatar TEXT NOT NULL DEFAULT 'app',story_id TEXT,comment_id TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS user_notifications(
      id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'welcome',sender_name TEXT NOT NULL DEFAULT 'Dramio',
      sender_avatar TEXT NOT NULL DEFAULT 'app',story_id TEXT,comment_id TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    for(const [table,column] of [['app_notifications','story_id'],['app_notifications','comment_id'],['user_notifications','story_id'],['user_notifications','comment_id']]){
      const cols=await env.DB.prepare(`PRAGMA table_info(${table})`).all();
      if(!(cols.results||[]).some(c=>c.name===column))await env.DB.prepare(`ALTER TABLE ${table} ADD COLUMN ${column} TEXT`).run();
    }
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS notification_dismissals(
      visitor_id TEXT NOT NULL,source TEXT NOT NULL,notification_id INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY(visitor_id,source,notification_id))`).run();
    const visitorInput=String(u.searchParams.get('visitor_id')||'').trim();
    let personal=[],global=[];
    if(/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput)){
     const visitor=await resolveEngagementVisitor(env,visitorInput);
     const own=await env.DB.prepare(`SELECT id,title,body,type,sender_name,sender_avatar,story_id,comment_id,created_at,'user' AS source
       FROM user_notifications WHERE visitor_id=? AND NOT EXISTS(SELECT 1 FROM notification_dismissals d WHERE d.visitor_id=? AND d.source='user' AND d.notification_id=user_notifications.id) ORDER BY id DESC LIMIT 100`).bind(visitor,visitor).all();
     personal=own.results||[];
     const all=await env.DB.prepare(`SELECT id,title,body,type,sender_name,sender_avatar,story_id,comment_id,created_at,'global' AS source
       FROM app_notifications WHERE NOT EXISTS(SELECT 1 FROM notification_dismissals d WHERE d.visitor_id=? AND d.source='global' AND d.notification_id=app_notifications.id) ORDER BY id DESC LIMIT 100`).bind(visitor).all();
     global=all.results||[];
    }
    const merged=[...global,...personal].sort((x,y)=>String(y.created_at).localeCompare(String(x.created_at))).slice(0,100);
    return respond(req,{notifications:merged});
   }

   if(p==='/api/notifications/dismiss'&&req.method==='POST'){
    const b=await req.json().catch(()=>({}));
    const visitorInput=String(b.visitor_id||'').trim();
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'معرّف المستخدم غير صالح'},400);
    const visitor=await resolveEngagementVisitor(env,visitorInput);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS notification_dismissals(visitor_id TEXT NOT NULL,source TEXT NOT NULL,notification_id INTEGER NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(visitor_id,source,notification_id))`).run();
    if(b.all===true){
      const personal=await env.DB.prepare('SELECT id FROM user_notifications WHERE visitor_id=?').bind(visitor).all();
      const globals=await env.DB.prepare('SELECT id FROM app_notifications').all();
      const statements=[...(personal.results||[]).map(x=>env.DB.prepare("INSERT OR IGNORE INTO notification_dismissals(visitor_id,source,notification_id) VALUES(?,'user',?)").bind(visitor,x.id)),...(globals.results||[]).map(x=>env.DB.prepare("INSERT OR IGNORE INTO notification_dismissals(visitor_id,source,notification_id) VALUES(?,'global',?)").bind(visitor,x.id))];
      if(statements.length)await env.DB.batch(statements);
    }else{
      const source=String(b.source||''),id=Number(b.id);
      if(!['user','global'].includes(source)||!Number.isInteger(id)||id<1)return respond(req,{error:'بيانات الإشعار غير صالحة'},400);
      await env.DB.prepare('INSERT OR IGNORE INTO notification_dismissals(visitor_id,source,notification_id) VALUES(?,?,?)').bind(visitor,source,id).run();
    }
    return respond(req,{success:true});
   }

   if(p==='/api/admin/users'&&req.method==='GET'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'مستخدم Dramio',avatar_key TEXT NOT NULL DEFAULT '',xp INTEGER NOT NULL DEFAULT 0,is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    const rows=await env.DB.prepare(`SELECT visitor_id,display_name,avatar_key,last_seen FROM engagement_profiles ORDER BY last_seen DESC LIMIT 1000`).all();
    return respond(req,{users:rows.results||[]});
   }
   if(/^\/api\/admin\/user\/[a-zA-Z0-9-]{20,80}\/reset-name$/.test(p)&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    const visitor=p.split('/')[4];
    await env.DB.prepare(`UPDATE engagement_profiles SET display_name='مستخدم Dramio',last_seen=CURRENT_TIMESTAMP WHERE visitor_id=?`).bind(visitor).run();
    await env.DB.prepare(`UPDATE comments SET display_name='مستخدم Dramio' WHERE visitor_token=? OR visitor_token IN (SELECT visitor_id FROM engagement_identity_links WHERE account_visitor_id=?)`).bind(visitor,visitor).run();
    await env.DB.prepare(`UPDATE users SET display_name='مستخدم Dramio',updated_at=CURRENT_TIMESTAMP WHERE google_sub IN (SELECT google_sub FROM engagement_google_links WHERE visitor_id=?)`).bind(visitor).run().catch(()=>{});
    return respond(req,{success:true,display_name:'مستخدم Dramio'});
   }

   if(/^\/api\/admin\/user\/[a-zA-Z0-9-]{20,80}\/reset-image$/.test(p)&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    const visitor=p.split('/')[4];
    await env.DB.prepare(`UPDATE engagement_profiles SET avatar_key='',last_seen=CURRENT_TIMESTAMP WHERE visitor_id=?`).bind(visitor).run();
    await env.DB.prepare(`UPDATE comments SET avatar='' WHERE visitor_token=? OR visitor_token IN (SELECT visitor_id FROM engagement_identity_links WHERE account_visitor_id=?)`).bind(visitor,visitor).run();
    await env.DB.prepare(`UPDATE users SET avatar_url='',updated_at=CURRENT_TIMESTAMP WHERE google_sub IN (SELECT google_sub FROM engagement_google_links WHERE visitor_id=?)`).bind(visitor).run().catch(()=>{});
    return respond(req,{success:true,avatar_key:''});
   }

   if(p==='/api/admin/comments'&&req.method==='GET'){ 
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    const r=await env.DB.prepare(`SELECT c.id,c.story_id,c.parent_id,c.display_name,c.avatar,c.content,c.likes_count,c.created_at,s.title AS story_title
      FROM comments c LEFT JOIN stories s ON s.id=c.story_id ORDER BY c.created_at DESC LIMIT 1000`).all();
    return respond(req,{comments:(r.results||[]).map(c=>({...c,id:String(c.id),story_id:String(c.story_id),parent_id:c.parent_id==null?null:String(c.parent_id),likes_count:Number(c.likes_count||0)}))});
   }

   if(/^\/api\/admin\/comment\/\d+$/.test(p)&&req.method==='DELETE'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    const cid=Number(p.split('/')[4]);
    await env.DB.prepare('DELETE FROM comments WHERE id=?').bind(cid).run();
    return respond(req,{success:true});
   }

   if(p==='/api/rewarded/status'&&req.method==='GET'){
    await ensureCategories(env);
    const nonce=String(u.searchParams.get('nonce')||'');
    const visitorInput=String(u.searchParams.get('visitor_id')||'');
    if(!/^[A-Za-z0-9_-]{12,32}$/.test(nonce)||!/^[A-Za-z0-9-]{20,80}$/.test(visitorInput))return respond(req,{error:'طلب غير صالح'},400);
    const alias=await env.DB.prepare('SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=?').bind(visitorInput).first();
    const visitor=String(alias?.account_visitor_id||visitorInput);
    const claim=await env.DB.prepare('SELECT reward_kind FROM admob_reward_claims WHERE nonce=? AND visitor_id=?').bind(nonce,visitor).first();
    return respond(req,{completed:Boolean(claim),kind:claim?.reward_kind||null});
   }

   if(/^\/api\/story\/\d+\/parts$/.test(p)&&req.method==='GET'){
    await ensureCategories(env);
    const sid=Number(p.split('/')[3]);

    const story=await env.DB.prepare(
     'SELECT id FROM stories WHERE id=? AND is_published=1'
    ).bind(sid).first();

    if(!story){
     return respond(req,{error:'القصة غير موجودة'},404);
    }

    const r=await env.DB.prepare(
     'SELECT id,story_id,title,description AS episode_summary,content_text,audio_url AS audio_path,video_url AS video_path,image_url AS image_path,part_number AS sort_order,is_side_episode,CASE WHEN is_side_episode=0 OR EXISTS(SELECT 1 FROM side_episode_unlocks su WHERE su.part_id=story_parts.id AND su.visitor_id=?) THEN 1 ELSE 0 END AS is_unlocked,created_at AS published_at FROM story_parts WHERE story_id=? AND is_published=1 ORDER BY is_side_episode,part_number,id'
    ).bind(String(u.searchParams.get('visitor_id')||''),sid).all();

    return respond(req,{
     parts:(r.results||[]).map(x=>({
      ...x,
      id:String(x.id),
      story_id:String(x.story_id)
     }))
    });
   }

   if(/^\/api\/admin\/story\/\d+\/parts$/.test(p)&&req.method==='GET'){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const sid=Number(p.split('/')[4]);

    const r=await env.DB.prepare(
     'SELECT id,story_id,title,description AS episode_summary,content_text,audio_url AS audio_path,video_url AS video_path,image_url AS image_path,part_number AS sort_order,is_side_episode FROM story_parts WHERE story_id=? ORDER BY is_side_episode,part_number,id'
    ).bind(sid).all();

    return respond(req,{
     parts:(r.results||[]).map(x=>({
      ...x,
      id:String(x.id),
      story_id:String(x.story_id)
     }))
    });
   }

   if(/^\/api\/admin\/story\/\d+\/parts$/.test(p)&&req.method==='POST'){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const sid=Number(p.split('/')[4]);
    const b=await req.json();

    if(!Number.isInteger(sid)||!String(b.title||'').trim()){
     return respond(req,{error:'عنوان الفصل مطلوب'},400);
    }

    const story=await env.DB.prepare(
     'SELECT id,story_type,media_type FROM stories WHERE id=?'
    ).bind(sid).first();

    if(!story){
     return respond(req,{error:'القصة غير موجودة'},404);
    }
    const isTextNovel=String(story.story_type||'audio')==='text';
    const isVideo=String(story.media_type||'audio')==='video';
    const contentText=String(b.content_text||'').trim();
    const audioPath=String(b.audio_path||'').trim();
    const videoPath=String(b.video_path||'').trim();
    if(isTextNovel ? !contentText : isVideo ? !/^videos\/[a-zA-Z0-9._/-]+\.mp4$/i.test(videoPath) : !audioPath.startsWith('audio/')){
     return respond(req,{error:isTextNovel?'نص الفصل مطلوب':isVideo?'ملف MP4 مطلوب':'عنوان الجزء وملف MP3 مطلوبان'},400);
    }
    const shortStory=await env.DB.prepare(`SELECT 1 AS found
     FROM story_categories sc JOIN categories c ON c.id=sc.category_id
     WHERE sc.story_id=? AND c.slug='short-stories' LIMIT 1`).bind(sid).first();
    if(shortStory)return respond(req,{error:'القصص القصيرة تُنشر في حلقة واحدة ولا تقبل إضافة أجزاء'},400);

    const isSideEpisode=!isTextNovel&&(b.is_side_episode===true||Number(b.is_side_episode)===1);
    const max=await env.DB.prepare(
     'SELECT COALESCE(MAX(part_number),0) AS n FROM story_parts WHERE story_id=? AND is_side_episode=?'
    ).bind(sid,isSideEpisode?1:0).first();

    const r=await env.DB.prepare(
     'INSERT INTO story_parts(story_id,part_number,title,description,audio_url,video_url,image_url,is_side_episode,content_text) VALUES(?,?,?,?,?,?,?,?,?)'
    ).bind(
     sid,
     Number(max?.n||0)+1,
     String(b.title).trim().slice(0,180),
     String(b.episode_summary||'').slice(0,5000),
     isTextNovel||isVideo?'':audioPath,
     isVideo?videoPath:null,b.image_path||null,isSideEpisode?1:0,
     isTextNovel?contentText.slice(0,100000):null
    ).run();
    // total_episodes is the admin-declared full novel length, not the number of chapters published so far.

    // The first MP3 episode moves a story out of Coming Soon and restores
    // the categories selected when the story was originally created.
    const storyForCategories=await env.DB.prepare(
     'SELECT audio_url,pending_category_ids FROM stories WHERE id=?'
    ).bind(sid).first();
    if(!String(storyForCategories?.audio_url||'').trim()&&storyForCategories?.pending_category_ids){
     try{
      const pendingIds=JSON.parse(storyForCategories.pending_category_ids);
      const restoredIds=await categoryIdsFromBody(env,{category_ids:pendingIds});
      await saveStoryCategories(env,sid,restoredIds);
      await env.DB.prepare(
       'UPDATE stories SET category_id=?,pending_category_ids=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?'
      ).bind(restoredIds[0],sid).run();
     }catch(error){
      console.error('Could not restore story categories after first MP3 episode',error);
     }
    }

    // Notify only users who are still subscribed to this story.
    try{
     const storyTitle=await env.DB.prepare('SELECT title FROM stories WHERE id=?').bind(sid).first();
     await notifyStorySubscribers(env,sid,String(storyTitle?.title||'Dramio'),String(b.title).trim());
    }catch(error){console.error('Story notification delivery failed',error);}
    return respond(req,{
     success:true,
     id:String(r.meta?.last_row_id||'')
    });
   }

   if(/^\/api\/admin\/part\/\d+$/.test(p)&&['PUT','DELETE'].includes(req.method)){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const pid=Number(p.split('/')[4]);

    const old=await env.DB.prepare(
     'SELECT * FROM story_parts WHERE id=?'
    ).bind(pid).first();

    if(!old){
     return respond(req,{error:'الجزء غير موجود'},404);
    }

    if(req.method==='DELETE'){
     await env.DB.prepare(
      'DELETE FROM story_parts WHERE id=?'
     ).bind(pid).run();
     // Keep the admin-declared full novel length when a published chapter is removed.

     for(const key of [old.audio_url,old.image_url]){
      if(key&&/^(audio\/[0-9a-f-]+\.mp3|images\/[0-9a-f-]+\.(jpg|png|webp))$/i.test(key))await env.MEDIA.delete(key);
     }
     if(old.video_url&&env.VIDEO_API_URL&&env.VIDEO_UPLOAD_TOKEN){
      await fetch(String(env.VIDEO_API_URL).replace(/\/$/,'')+'/delete/'+encodeURIComponent(old.video_url),{method:'DELETE',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN}}).catch(()=>{});
     }
     return respond(req,{success:true});
    }

    const b=await req.json();

    if(!String(b.title||'').trim()){
     return respond(req,{error:'عنوان الفصل مطلوب'},400);
    }
    const parentStory=await env.DB.prepare('SELECT story_type,media_type FROM stories WHERE id=?').bind(Number(old.story_id)).first();
    const isTextNovel=String(parentStory?.story_type||'audio')==='text';
    const isVideo=String(parentStory?.media_type||'audio')==='video';
    const newVideo=String(b.video_path??old.video_url??'').trim();
    const newText=String(b.content_text??old.content_text??'').trim();
    const newAudio=String(b.audio_path??old.audio_url??'').trim();
    if(isTextNovel&&!newText)return respond(req,{error:'نص الفصل مطلوب'},400);
    if(!isTextNovel&&!isVideo&&!newAudio.startsWith('audio/'))return respond(req,{error:'ملف MP3 مطلوب'},400);
    if(isVideo&&!/^videos\/[a-zA-Z0-9._/-]+\.mp4$/i.test(newVideo))return respond(req,{error:'ملف MP4 مطلوب'},400);

    await env.DB.prepare(
     'UPDATE story_parts SET title=?,description=?,audio_url=?,video_url=?,image_url=?,is_side_episode=?,content_text=?,updated_at=CURRENT_TIMESTAMP WHERE id=?'
    ).bind(
     String(b.title).trim().slice(0,180),
     String(b.episode_summary??old.description??'').slice(0,5000),
     isTextNovel||isVideo?'':newAudio,
     isVideo?newVideo:null,
     b.image_path||old.image_url||null,
     (!isTextNovel&&(b.is_side_episode===true||Number(b.is_side_episode)===1))?1:0,
     isTextNovel?newText.slice(0,100000):null,
     pid
    ).run();

    if(isVideo&&old.video_url&&newVideo!==old.video_url&&env.VIDEO_API_URL&&env.VIDEO_UPLOAD_TOKEN){
     await fetch(String(env.VIDEO_API_URL).replace(/\/$/,'')+'/delete/'+encodeURIComponent(old.video_url),{method:'DELETE',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN}}).catch(()=>{});
    }
    if(
     !isTextNovel&&!isVideo&&b.audio_path&&
     b.audio_path!==old.audio_url&&
     /^audio\/[0-9a-f-]+\.mp3$/i.test(old.audio_url)
    ){
     await env.MEDIA.delete(old.audio_url);
    }

    return respond(req,{success:true});
   }

   if(p.startsWith('/media/')&&['GET','HEAD'].includes(req.method)){
    const key=decodeURIComponent(p.slice(7));

    if(
     !/^(audio|images)\/[a-zA-Z0-9._/-]+$/.test(key)||
     key.split('/').includes('..')
    ){
     return respond(req,{error:'Invalid media path'},400);
    }

    const rangeHeader=req.headers.get('Range');
    let obj,status=200,start=0,end=-1;

    if(rangeHeader){
     const base=await env.MEDIA.head(key);

     if(!base){
      return respond(req,{error:'Not found'},404);
     }

     const size=base.size;
     const match=/^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());

     if(!match||(!match[1]&&!match[2])){
      return new Response(null,{
       status:416,
       headers:{
        'Content-Range':`bytes */${size}`,
        'Accept-Ranges':'bytes',
        ...corsHeaders(origin)
       }
      });
     }

     if(!match[1]){
      const suffix=Number(match[2]);
      start=Math.max(0,size-suffix);
      end=size-1;
     }else{
      start=Number(match[1]);
      end=match[2]?Math.min(Number(match[2]),size-1):size-1;
     }

     if(
      !Number.isSafeInteger(start)||
      !Number.isSafeInteger(end)||
      start<0||
      start>=size||
      end<start
     ){
      return new Response(null,{
       status:416,
       headers:{
        'Content-Range':`bytes */${size}`,
        'Accept-Ranges':'bytes',
        ...corsHeaders(origin)
       }
      });
     }

     obj=await env.MEDIA.get(key,{
      range:{offset:start,length:end-start+1}
     });

     status=206;
    }else{
     obj=await env.MEDIA.get(key);

     if(!obj){
      return respond(req,{error:'Not found'},404);
     }

     end=obj.size-1;
    }

    if(!obj){
     return respond(req,{error:'Not found'},404);
    }

    const h=new Headers(corsHeaders(origin));

    h.set(
     'Content-Type',
     obj.httpMetadata?.contentType||'application/octet-stream'
    );

    h.set('Cache-Control','public, max-age=3600');
    h.set('Accept-Ranges','bytes');

    if(status===206){
     h.set(
      'Content-Range',
      `bytes ${start}-${end}/${(await env.MEDIA.head(key)).size}`
     );

     h.set('Content-Length',String(end-start+1));
    }else if(obj.size){
     h.set('Content-Length',String(obj.size));
    }

    return new Response(req.method==='HEAD'?null:obj.body,{
     status,
     headers:h
    });
   }

   // Public teaser Shorts feed. Shorts are separate from full video stories.
   if(p==='/api/shorts'&&req.method==='GET'){
    await ensureShortsSchema(env);
    await ensureShortsEngagementSchema(env);
    const visitor=String(req.headers.get('X-Visitor-ID')||'');
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links(
      visitor_id TEXT PRIMARY KEY,account_visitor_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    const linkedIdentity=await env.DB.prepare('SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=? LIMIT 1').bind(visitor).first();
    const voterToken=String(linkedIdentity?.account_visitor_id||visitor);
    const rows=await env.DB.prepare(`SELECT sh.id,sh.title,sh.video_path,sh.cover_path,sh.story_id,sh.views,sh.sort_order,
      (SELECT COUNT(*) FROM short_likes sl WHERE sl.short_id=sh.id) AS likes_count,
      EXISTS(SELECT 1 FROM short_likes sl WHERE sl.short_id=sh.id AND sl.visitor_token=?) AS liked_by_me,
      s.title AS story_title,s.image_url AS story_image
      FROM shorts sh LEFT JOIN stories s ON s.id=sh.story_id
      WHERE sh.is_published=1 AND (sh.story_id IS NULL OR s.is_published=1)
      ORDER BY sh.sort_order ASC,sh.created_at DESC,sh.id DESC LIMIT 200`).bind(voterToken).all();
    return respond(req,{shorts:rows.results||[]});
   }
   if(/^\/api\/shorts\/\d+\/like$/.test(p)&&req.method==='POST'){
    await ensureShortsSchema(env); await ensureShortsEngagementSchema(env);
    const sid=Number(p.split('/')[3]),visitor=String(req.headers.get('X-Visitor-ID')||'');
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(visitor))return respond(req,{error:'تعذر التحقق من هوية الزائر'},400);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links(
      visitor_id TEXT PRIMARY KEY,account_visitor_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    const linkedIdentity=await env.DB.prepare('SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=? LIMIT 1').bind(visitor).first();
    const token=String(linkedIdentity?.account_visitor_id||visitor);
    const short=await env.DB.prepare('SELECT id FROM shorts WHERE id=? AND is_published=1').bind(sid).first();
    if(!short)return respond(req,{error:'المقطع غير موجود'},404);
    const existing=await env.DB.prepare('SELECT 1 AS yes FROM short_likes WHERE short_id=? AND visitor_token=?').bind(sid,token).first();
    if(existing)await env.DB.prepare('DELETE FROM short_likes WHERE short_id=? AND visitor_token=?').bind(sid,token).run();
    else await env.DB.prepare('INSERT OR IGNORE INTO short_likes(short_id,visitor_token) VALUES(?,?)').bind(sid,token).run();
    const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM short_likes WHERE short_id=?').bind(sid).first();
    return respond(req,{success:true,liked:!existing,likes_count:Number(count?.n||0)});
   }
   if(/^\/api\/shorts\/\d+\/comments$/.test(p)&&req.method==='GET'){
    await ensureShortsSchema(env); await ensureShortsEngagementSchema(env);
    const sid=Number(p.split('/')[3]),short=await env.DB.prepare('SELECT id,story_id FROM shorts WHERE id=? AND is_published=1').bind(sid).first();
    if(!short)return respond(req,{error:'المقطع غير موجود'},404);
    if(short.story_id!==null)return respond(req,{shared:true,story_id:String(short.story_id),comments:[]});
    const token=String(req.headers.get('X-Visitor-ID')||'');
    const rows=await env.DB.prepare(`SELECT id,short_id,parent_id,display_name,content,created_at,
      CASE WHEN visitor_token=? THEN 1 ELSE 0 END AS is_mine FROM short_comments WHERE short_id=? ORDER BY created_at,id LIMIT 1000`).bind(token,sid).all();
    return respond(req,{shared:false,comments:(rows.results||[]).map(c=>({...c,id:String(c.id),short_id:String(c.short_id),parent_id:c.parent_id==null?null:String(c.parent_id),is_mine:Number(c.is_mine)===1}))});
   }
   if(/^\/api\/shorts\/\d+\/comments$/.test(p)&&req.method==='POST'){
    await ensureShortsSchema(env); await ensureShortsEngagementSchema(env);
    const sid=Number(p.split('/')[3]),b=await req.json().catch(()=>({})),token=String(b.visitor_id||''),content=String(b.content||'').trim();
    const short=await env.DB.prepare('SELECT id,story_id FROM shorts WHERE id=? AND is_published=1').bind(sid).first();
    if(!short)return respond(req,{error:'المقطع غير موجود'},404);
    if(short.story_id!==null)return respond(req,{error:'هذا المقطع يستخدم تعليقات القصة المرتبطة'},409);
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(token))return respond(req,{error:'تعذر التحقق من هوية الزائر'},400);
    if(!content||content.length>1000)return respond(req,{error:'اكتب تعليقاً من 1 إلى 1000 حرف'},400);
    const parent=b.parent_id==null||b.parent_id===''?null:Number(b.parent_id);
    if(parent!==null&&!await env.DB.prepare('SELECT id FROM short_comments WHERE id=? AND short_id=?').bind(parent,sid).first())return respond(req,{error:'التعليق المراد الرد عليه غير موجود'},404);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_profiles(
      visitor_id TEXT PRIMARY KEY,display_name TEXT NOT NULL DEFAULT 'مستخدم Dramio',avatar_key TEXT NOT NULL DEFAULT '',
      xp INTEGER NOT NULL DEFAULT 0,is_member INTEGER NOT NULL DEFAULT 0,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_identity_links(
      visitor_id TEXT PRIMARY KEY,account_visitor_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`).run();
    const profile=await env.DB.prepare('SELECT display_name FROM engagement_profiles WHERE visitor_id=COALESCE((SELECT account_visitor_id FROM engagement_identity_links WHERE visitor_id=? LIMIT 1),?)').bind(token,token).first();
    const name=String(profile?.display_name||b.display_name||'زائر').trim().slice(0,40)||'زائر';
    const r=await env.DB.prepare('INSERT INTO short_comments(short_id,parent_id,visitor_token,display_name,content) VALUES(?,?,?,?,?)').bind(sid,parent,token,name,content).run();
    return respond(req,{success:true,id:String(r.meta?.last_row_id||''),parent_id:parent===null?null:String(parent)},201);
   }
   if(/^\/api\/short-comment\/\d+$/.test(p)&&req.method==='DELETE'){
    await ensureShortsEngagementSchema(env);
    const cid=Number(p.split('/').pop()),b=await req.json().catch(()=>({})),token=String(b.visitor_id||'');
    if(!/^[a-zA-Z0-9-]{20,80}$/.test(token))return respond(req,{error:'تعذر التحقق من ملكية التعليق'},400);
    const row=await env.DB.prepare('SELECT id FROM short_comments WHERE id=? AND visitor_token=?').bind(cid,token).first();
    if(!row)return respond(req,{error:'يمكنك حذف تعليقاتك فقط'},403);
    await env.DB.prepare('DELETE FROM short_comments WHERE id=?').bind(cid).run(); return respond(req,{success:true});
   }

   if(/^\/api\/shorts\/\d+\/view$/.test(p)&&req.method==='POST'){
    await ensureShortsSchema(env);
    const sid=Number(p.split('/')[3]);
    const visitor=req.headers.get('X-Visitor-ID')||'';
    const identity=await requestIdentity(req,visitor);
    if(!(await rateLimit(env,'short-view:'+identity.ipKey+':'+sid,20,60)))return respond(req,{success:true},200);
    await env.DB.prepare('UPDATE shorts SET views=views+1 WHERE id=? AND is_published=1').bind(sid).run();
    const row=await env.DB.prepare('SELECT views FROM shorts WHERE id=?').bind(sid).first();
    return respond(req,{success:true,views:Number(row?.views||0)});
   }

   if(p==='/api/admin/login'&&req.method==='POST'){
    return respond(req,{error:'استخدمي تسجيل الدخول بحساب Google الموثّق للمشرف.'},410);
   }

   if(p==='/api/admin/shorts'&&req.method==='GET'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await ensureShortsSchema(env);
    const rows=await env.DB.prepare(`SELECT sh.*,s.title AS story_title FROM shorts sh LEFT JOIN stories s ON s.id=sh.story_id ORDER BY sh.sort_order,sh.created_at DESC`).all();
    return respond(req,{shorts:rows.results||[]});
   }
   if(p==='/api/admin/shorts'&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await ensureShortsSchema(env);
    const b=await req.json().catch(()=>({}));
    const title=String(b.title||'').trim().slice(0,120),video=String(b.video_path||''),cover=String(b.cover_path||''),storyId=b.story_id===null||b.story_id===undefined||b.story_id===''?null:Number(b.story_id),sort=Number(b.sort_order||0);
    if(!title||!/^videos\/[0-9a-f-]{36}\.mp4$/i.test(video)||(storyId!==null&&!Number.isInteger(storyId)))return respond(req,{error:'العنوان والفيديو غير مكتملين'},400);
    if(storyId!==null){const story=await env.DB.prepare('SELECT id FROM stories WHERE id=? AND is_published=1').bind(storyId).first();if(!story)return respond(req,{error:'القصة المرتبطة غير موجودة أو غير منشورة'},404);}
    const result=await env.DB.prepare('INSERT INTO shorts(title,video_path,cover_path,story_id,sort_order,is_published) VALUES(?,?,?,?,?,?)').bind(title,video,cover,storyId,sort,b.is_published===false?0:1).run();
    return respond(req,{success:true,id:Number(result.meta?.last_row_id||0)});
   }
   if(/^\/api\/admin\/shorts\/\d+$/.test(p)&&req.method==='PUT'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await ensureShortsSchema(env);
    const sid=Number(p.split('/').pop()),b=await req.json().catch(()=>({}));
    const title=String(b.title||'').trim().slice(0,120),video=String(b.video_path||''),cover=String(b.cover_path||''),storyId=b.story_id===null||b.story_id===undefined||b.story_id===''?null:Number(b.story_id),sort=Number(b.sort_order||0);
    if(!title||!/^videos\/[0-9a-f-]{36}\.mp4$/i.test(video)||(storyId!==null&&!Number.isInteger(storyId)))return respond(req,{error:'بيانات المقطع غير مكتملة'},400);
    if(storyId!==null){const story=await env.DB.prepare('SELECT id FROM stories WHERE id=? AND is_published=1').bind(storyId).first();if(!story)return respond(req,{error:'القصة المرتبطة غير موجودة أو غير منشورة'},404);}
    await env.DB.prepare('UPDATE shorts SET title=?,video_path=?,cover_path=?,story_id=?,sort_order=?,is_published=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(title,video,cover,storyId,sort,b.is_published===false?0:1,sid).run();
    return respond(req,{success:true});
   }
   if(/^\/api\/admin\/shorts\/\d+$/.test(p)&&req.method==='DELETE'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await ensureShortsSchema(env);
    await env.DB.prepare('DELETE FROM shorts WHERE id=?').bind(Number(p.split('/').pop())).run();
    return respond(req,{success:true});
   }

   if(p==='/api/admin/video-upload-url'&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    if(!env.VIDEO_API_URL||!env.VIDEO_UPLOAD_TOKEN)return respond(req,{error:'خدمة تخزين الفيديو غير مهيأة في Worker الرئيسي'},503);
    const b=await req.json().catch(()=>({}));
    const filename=String(b.filename||'').toLowerCase();
    if(!filename.endsWith('.mp4'))return respond(req,{error:'اختاري ملف MP4'},415);
    return respond(req,{success:true,key:'videos/'+id()+'.mp4'});
   }
   if(p==='/api/admin/video-multipart/create'&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    if(!env.VIDEO_API_URL||!env.VIDEO_UPLOAD_TOKEN)return respond(req,{error:'خدمة تخزين الفيديو غير مهيأة'},503);
    const b=await req.json().catch(()=>({}));
    const key=String(b.key||'');
    if(!/^videos\/[0-9a-f-]{36}\.mp4$/i.test(key))return respond(req,{error:'Invalid video key'},400);
    const upstream=await fetch(String(env.VIDEO_API_URL).replace(/\/$/,'')+'/multipart/create',{method:'POST',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN,'Content-Type':'application/json'},body:JSON.stringify({key})});
    const payload=await upstream.text();
    return respond(req,(()=>{try{return JSON.parse(payload)}catch(_){return {error:'تعذر بدء رفع الفيديو'}}})(),upstream.status);
   }
   if(p==='/api/admin/video-multipart/part'&&req.method==='PUT'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    if(!env.VIDEO_API_URL||!env.VIDEO_UPLOAD_TOKEN)return respond(req,{error:'خدمة تخزين الفيديو غير مهيأة'},503);
    const key=u.searchParams.get('key')||'', uploadId=u.searchParams.get('uploadId')||'', partNumber=u.searchParams.get('partNumber')||'';
    if(!/^videos\/[0-9a-f-]{36}\.mp4$/i.test(key)||!uploadId||!/^\d+$/.test(partNumber))return respond(req,{error:'بيانات جزء الفيديو غير صالحة'},400);
    const target=String(env.VIDEO_API_URL).replace(/\/$/,'')+'/multipart/part?key='+encodeURIComponent(key)+'&uploadId='+encodeURIComponent(uploadId)+'&partNumber='+partNumber;
    const headers={'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN,'Content-Type':'application/octet-stream'};
    const len=req.headers.get('Content-Length'); if(len)headers['Content-Length']=len;
    const upstream=await fetch(target,{method:'PUT',headers,body:req.body});
    const payload=await upstream.text();
    return respond(req,(()=>{try{return JSON.parse(payload)}catch(_){return {error:'فشل رفع جزء الفيديو'}}})(),upstream.status);
   }
   if((p==='/api/admin/video-multipart/complete'||p==='/api/admin/video-multipart/abort')&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    if(!env.VIDEO_API_URL||!env.VIDEO_UPLOAD_TOKEN)return respond(req,{error:'خدمة تخزين الفيديو غير مهيأة'},503);
    const body=await req.text();
    const action=p.endsWith('/complete')?'complete':'abort';
    const upstream=await fetch(String(env.VIDEO_API_URL).replace(/\/$/,'')+'/multipart/'+action,{method:'POST',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN,'Content-Type':'application/json'},body});
    const payload=await upstream.text();
    return respond(req,(()=>{try{return JSON.parse(payload)}catch(_){return {error:'تعذر إنهاء عملية رفع الفيديو'}}})(),upstream.status);
   }
   if(p.startsWith('/api/admin/video-upload/')&&req.method==='PUT'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    if(!env.VIDEO_API_URL||!env.VIDEO_UPLOAD_TOKEN)return respond(req,{error:'خدمة تخزين الفيديو غير مهيأة'},503);
    const key=decodeURIComponent(p.slice('/api/admin/video-upload/'.length));
    if(!/^videos\/[0-9a-f-]{36}\.mp4$/i.test(key))return respond(req,{error:'Invalid video key'},400);
    const type=req.headers.get('Content-Type')||'';
    const length=req.headers.get('Content-Length')||'';
    if(type!=='video/mp4'||!/^\d+$/.test(length)||Number(length)<1||Number(length)>200*1024*1024)return respond(req,{error:'ملف MP4 غير صالح أو يتجاوز 200MB'},413);
    const target=String(env.VIDEO_API_URL).replace(/\/$/,'')+'/upload/'+key;
    const upstream=await fetch(target,{method:'PUT',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN,'Content-Type':'video/mp4','Content-Length':length},body:req.body});
    const payload=await upstream.text();
    return respond(req,(()=>{try{return JSON.parse(payload)}catch(_){return {error:'Video storage upload failed'}}})(),upstream.status);
   }
   if(p.startsWith('/api/admin/video-delete/')&&req.method==='DELETE'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    if(!env.VIDEO_API_URL||!env.VIDEO_UPLOAD_TOKEN)return respond(req,{error:'خدمة تخزين الفيديو غير مهيأة'},503);
    const key=decodeURIComponent(p.slice('/api/admin/video-delete/'.length));
    if(!/^videos\/[0-9a-f-]{36}\.mp4$/i.test(key))return respond(req,{error:'Invalid video key'},400);
    const upstream=await fetch(String(env.VIDEO_API_URL).replace(/\/$/,'')+'/delete/'+key,{method:'DELETE',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN}});
    const payload=await upstream.text();
    return respond(req,(()=>{try{return JSON.parse(payload)}catch(_){return {error:'Video storage delete failed'}}})(),upstream.status);
   }

   if(p==='/api/upload-url'&&req.method==='POST'){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const kind=u.searchParams.get('kind');
    const type=u.searchParams.get('type')||'';
    const filename=safeFile(u.searchParams.get('filename'));

    let folder,ext;

    if(
     kind==='audio'&&
     /\.mp3$/i.test(filename)&&
     (
      type==='audio/mpeg'||
      type==='audio/mp3'||
      type==='application/octet-stream'
     )
    ){
     folder='audio';
     ext='.mp3';
    }else if(
     ['story','story-wide','category','part-image','story-character'].includes(kind)&&
     ['image/jpeg','image/png','image/webp'].includes(type)
    ){
     folder='images';
     ext=type==='image/jpeg'?'.jpg':
         type==='image/png'?'.png':'.webp';
    }else{
     return respond(req,{
      error:'نوع الملف غير مدعوم. استخدمي MP3 وصور JPG أو PNG أو WebP.'
     },415);
    }

    return respond(req,{key:folder+'/'+id()+ext});
   }

   if(p.startsWith('/api/upload/')&&req.method==='PUT'){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const key=decodeURIComponent(
     p.slice('/api/upload/'.length)
    );

    if(
     !/^(audio|images)\/[0-9a-f-]{36}\.(mp3|jpg|png|webp)$/i.test(key)
    ){
     return respond(req,{error:'Invalid upload key'},400);
    }

    const type=req.headers.get('Content-Type')||'application/octet-stream';
    const isAudio=key.startsWith('audio/');

    if(
     isAudio&&
     type!=='audio/mpeg'&&
     type!=='audio/mp3'&&
     type!=='application/octet-stream'
    ){
     return respond(req,{error:'ملف الصوت يجب أن يكون MP3'},415);
    }

    const max=isAudio?100*1024*1024:8*1024*1024;
    const buf=await req.arrayBuffer();

    if(buf.byteLength>max){
     return respond(req,{
      error:isAudio
       ?'حجم MP3 يتجاوز 100 ميغابايت'
       :'حجم الصورة يتجاوز 8 ميغابايت'
     },413);
    }

    await env.MEDIA.put(key,buf,{
     httpMetadata:{
      contentType:isAudio?'audio/mpeg':type
     }
    });

    return respond(req,{success:true,key});
   }

   if(p==='/api/admin/analytics'&&req.method==='GET'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS story_analytics_events(
      id INTEGER PRIMARY KEY AUTOINCREMENT,story_id INTEGER NOT NULL,episode_id TEXT NOT NULL DEFAULT '',
      visitor_id TEXT NOT NULL DEFAULT '',event_type TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    const url=new URL(req.url); const period=url.searchParams.get('period')||'30d';
    const since=period==='all'?'1970-01-01':period==='7d'?"datetime('now','-7 days')":period==='today'?"date('now')":"datetime('now','-30 days')";
    // Both joined tables contain created_at; qualify the analytics column.
    const where=period==='all'?'1=1':`e.created_at >= ${since}`;
    const totals=await env.DB.prepare(`SELECT
      SUM(CASE WHEN e.event_type='story_open' THEN 1 ELSE 0 END) AS story_opens,
      SUM(CASE WHEN e.event_type='episode_play' THEN 1 ELSE 0 END) AS episode_plays,
      SUM(CASE WHEN e.event_type='episode_complete' THEN 1 ELSE 0 END) AS episode_completions,
      SUM(CASE WHEN e.event_type='favorite_add' THEN 1 ELSE 0 END) AS favorite_adds
      FROM story_analytics_events e WHERE ${where}`).first();
    const top=await env.DB.prepare(`SELECT s.id,s.title,s.views,
      SUM(CASE WHEN e.event_type='story_open' THEN 1 ELSE 0 END) AS opens,
      SUM(CASE WHEN e.event_type='episode_play' THEN 1 ELSE 0 END) AS plays,
      SUM(CASE WHEN e.event_type='episode_complete' THEN 1 ELSE 0 END) AS completions,
      SUM(CASE WHEN e.event_type='favorite_add' THEN 1 ELSE 0 END) AS favorites
      FROM stories s LEFT JOIN story_analytics_events e ON e.story_id=s.id AND ${where}
      GROUP BY s.id ORDER BY plays DESC,opens DESC,s.views DESC LIMIT 10`).all();
    const episodes=await env.DB.prepare(`SELECT e.story_id, s.title AS story_title, e.episode_id,
      CASE WHEN e.episode_id='' THEN 'الحلقة الأولى' ELSE COALESCE(sp.title,'الحلقة ' || CAST(sp.part_number+1 AS TEXT)) END AS episode_title,
      SUM(CASE WHEN e.event_type='episode_play' THEN 1 ELSE 0 END) AS plays,
      SUM(CASE WHEN e.event_type='episode_complete' THEN 1 ELSE 0 END) AS completions
      FROM story_analytics_events e
      JOIN stories s ON s.id=e.story_id
      LEFT JOIN story_parts sp ON CAST(sp.id AS TEXT)=e.episode_id AND sp.story_id=e.story_id
      WHERE ${where} AND e.event_type IN ('episode_play','episode_complete')
      GROUP BY e.story_id,e.episode_id
      ORDER BY plays DESC,completions DESC LIMIT 50`).all();
    return respond(req,{period,totals:totals||{},top_stories:top.results||[],top_episodes:episodes.results||[],revenue:{actual_available:false,estimated_available:false,reason:'يلزم ربط مرات ظهور الإعلانات بالقصة للحصول على تقدير موثوق لكل قصة. تقرير AdMob القياسي إجمالي على مستوى التطبيق.'}});
   }

   if(p==='/api/admin/audience'&&req.method==='GET'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS audience_events(id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,event_type TEXT NOT NULL,story_id INTEGER NOT NULL DEFAULT 0,episode_id TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS audience_sessions(visitor_id TEXT PRIMARY KEY,session_started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,total_seconds INTEGER NOT NULL DEFAULT 0,app_opens INTEGER NOT NULL DEFAULT 0,last_story_id INTEGER NOT NULL DEFAULT 0,last_episode_id TEXT NOT NULL DEFAULT '',last_event TEXT NOT NULL DEFAULT 'app_open')`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,google_sub TEXT NOT NULL UNIQUE,email TEXT NOT NULL UNIQUE,display_name TEXT NOT NULL,avatar_key TEXT NOT NULL DEFAULT 'dramio-default',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS engagement_google_links(google_sub TEXT PRIMARY KEY,visitor_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    const rows=await env.DB.prepare(`SELECT ep.visitor_id,ep.display_name,ep.avatar_key,ep.last_seen,
      COALESCE(u.email,'') AS email,COALESCE(s.total_seconds,0) AS total_seconds,
      COALESCE(s.app_opens,0) AS app_opens,COALESCE(s.last_story_id,0) AS last_story_id,
      COALESCE(s.last_episode_id,'') AS last_episode_id,COALESCE(s.last_event,'') AS last_event,
      CASE WHEN op.last_seen>=datetime('now','-2 minutes') THEN 1 ELSE 0 END AS is_online,
      (SELECT COUNT(*) FROM audience_events ae WHERE ae.visitor_id=ep.visitor_id AND ae.event_type='episode_complete') AS completed_episodes,
      (SELECT COUNT(DISTINCT story_id) FROM audience_events ae WHERE ae.visitor_id=ep.visitor_id AND ae.event_type='story_open') AS stories_opened,
      (SELECT COUNT(*) FROM audience_events ae WHERE ae.visitor_id=ep.visitor_id AND ae.event_type='favorite_add') AS favorites_added
      FROM engagement_profiles ep
      LEFT JOIN audience_sessions s ON s.visitor_id=ep.visitor_id
      LEFT JOIN online_presence op ON op.visitor_id=ep.visitor_id
      LEFT JOIN engagement_google_links gl ON gl.visitor_id=ep.visitor_id
      LEFT JOIN users u ON u.google_sub=gl.google_sub
      ORDER BY is_online DESC,ep.last_seen DESC LIMIT 1000`).all();
    await env.DB.prepare(`ALTER TABLE engagement_profiles ADD COLUMN country TEXT NOT NULL DEFAULT ''`).run().catch(()=>{});
    const online=await env.DB.prepare(`SELECT COUNT(*) AS n FROM online_presence WHERE last_seen>=datetime('now','-2 minutes')`).first();
    const daily=await env.DB.prepare(`SELECT COUNT(DISTINCT visitor_id) AS n FROM audience_events WHERE event_type IN ('app_open','app_return') AND date(created_at)=date('now')`).first();
    const returns=await env.DB.prepare(`SELECT COUNT(*) AS n FROM audience_events WHERE event_type='app_return'`).first();
    const total=await env.DB.prepare(`SELECT COUNT(DISTINCT visitor_id) AS n FROM engagement_profiles`).first();
    const countryRows=await env.DB.prepare(`SELECT COALESCE(NULLIF(country,''),'XX') AS code,COUNT(DISTINCT visitor_id) AS users FROM engagement_profiles GROUP BY COALESCE(NULLIF(country,''),'XX') ORDER BY users DESC`).all();
    const countryTotal=(countryRows.results||[]).reduce((sum,row)=>sum+Number(row.users||0),0);
    const displayNames=new Intl.DisplayNames(['ar'],{type:'region'});
    const countries=(countryRows.results||[]).map(row=>{const code=String(row.code||'XX');let name='غير معروف';try{if(code!=='XX')name=displayNames.of(code)||name;}catch(_){}const count=Number(row.users||0);return {code,name,users:count,percentage:countryTotal?Number((count*100/countryTotal).toFixed(1)):0};});
    return respond(req,{online:Number(online?.n||0),daily_users:Number(daily?.n||0),app_returns:Number(returns?.n||0),total_users:Number(total?.n||0),countries,users:(rows.results||[]).map(row=>({...row,avatar_url:row.avatar_key?`${u.origin}/media/${row.avatar_key}`:''}))});
   }
   if(/^\/api\/admin\/audience\/[a-zA-Z0-9-]{20,100}$/.test(p)&&req.method==='GET'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    const visitor=p.split('/').pop();
    const profile=await env.DB.prepare(`SELECT ep.visitor_id,ep.display_name,ep.avatar_key,ep.last_seen,COALESCE(u.email,'') AS email,
      COALESCE(s.total_seconds,0) AS total_seconds,COALESCE(s.app_opens,0) AS app_opens,
      COALESCE(s.last_story_id,0) AS last_story_id,COALESCE(s.last_episode_id,'') AS last_episode_id
      FROM engagement_profiles ep LEFT JOIN audience_sessions s ON s.visitor_id=ep.visitor_id
      LEFT JOIN engagement_google_links gl ON gl.visitor_id=ep.visitor_id LEFT JOIN users u ON u.google_sub=gl.google_sub
      WHERE ep.visitor_id=?`).bind(visitor).first();
    if(!profile)return respond(req,{error:'المستخدم غير موجود'},404);
    const events=await env.DB.prepare(`SELECT ae.event_type,ae.story_id,ae.episode_id,ae.created_at,COALESCE(st.title,'') AS story_title
      FROM audience_events ae LEFT JOIN stories st ON st.id=ae.story_id WHERE ae.visitor_id=? ORDER BY ae.created_at DESC LIMIT 100`).bind(visitor).all();
    return respond(req,{user:{...profile,avatar_url:profile.avatar_key?`${u.origin}/media/${profile.avatar_key}`:''},events:events.results||[]});
   }

   if(p==='/api/admin/catalog'&&req.method==='GET'){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }
    await ensureCategories(env);

    const [cats,stories]=await Promise.all([
     env.DB.prepare(
      'SELECT id,name AS title,slug,NULL AS emoji,sort_order,image_url AS image_path FROM categories WHERE is_active=1 ORDER BY sort_order,id'
     ).all(),

     env.DB.prepare(
      `SELECT id,title,description,story_text,first_part_title,category_id,audio_url AS audio_path,video_url AS video_path,CASE WHEN media_type='video' THEN 'video' ELSE story_type END AS story_type,image_url AS image_path,wide_image_url AS wide_image_path,suggested_image_url AS suggested_image_path,total_episodes,status,character_one_name,character_two_name,character_three_name,character_one_image_url AS character_one_image_path,character_two_image_url AS character_two_image_path,character_three_image_url AS character_three_image_path,views,created_at,pending_category_ids,
       EXISTS(SELECT 1 FROM story_parts sp WHERE sp.story_id=stories.id AND sp.is_published=1 AND (COALESCE(TRIM(sp.audio_url),'')<>'' OR COALESCE(TRIM(sp.video_url),'')<>'' OR COALESCE(TRIM(sp.content_text),'')<>'')) AS has_parts
       FROM stories ORDER BY created_at DESC,id DESC`
     ).all()
    ]);

    const enriched=await attachStoryCategories(env,stories.results||[]);
    return respond(req,{
     categories:(cats.results||[]).map(c=>({...c,id:String(c.id),emoji:CATEGORIES.find(x=>x.slug===c.slug)?.emoji||'📚'})),
     stories:enriched.map(s=>{
      let adminCategoryIds=s.category_ids.map(String);
      if(!String(s.audio_path||'').trim()&&!String(s.video_path||'').trim()&&s.pending_category_ids){
       try{const parsed=JSON.parse(s.pending_category_ids);if(Array.isArray(parsed)&&parsed.length)adminCategoryIds=parsed.map(String);}catch(_){}
      }
      return {...s,id:String(s.id),category_id:String(s.category_id),category_ids:adminCategoryIds,has_parts:Number(s.has_parts||0)};
     })
    });
   }

   if(p==='/api/admin/category'&&req.method==='POST'){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const b=await req.json();
    const title=String(b.title||'').trim();

    if(!title||!b.image_path){
     return respond(req,{
      error:'اسم التصنيف وصورة الغلاف مطلوبان'
     },400);
    }

    const max=await env.DB.prepare(
     'SELECT COALESCE(MAX(sort_order),0) AS n FROM categories'
    ).first();

    const slug='custom-'+crypto.randomUUID();

    const result=await env.DB.prepare(
     'INSERT INTO categories (name,slug,image_url,sort_order,is_active) VALUES (?,?,?,?,1)'
    ).bind(
     title.slice(0,100),
     slug,
     b.image_path,
     Number(max?.n||0)+1
    ).run();

    return respond(req,{
     success:true,
     id:result.meta?.last_row_id
    });
   }

   if(p.startsWith('/api/admin/category/')&&req.method==='PUT'){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const cid=decodeURIComponent(p.split('/').pop());
    const b=await req.json();

    if(!/^\d+$/.test(cid)){
     return respond(req,{error:'التصنيف غير موجود'},404);
    }

    if(!String(b.title||'').trim()){
     return respond(req,{error:'اسم التصنيف مطلوب'},400);
    }

    const old=await env.DB.prepare(
     'SELECT image_url,slug,name FROM categories WHERE id=?'
    ).bind(Number(cid)).first();

    if(!old){
     return respond(req,{error:'التصنيف غير موجود'},404);
    }
    const isBuiltIn=['coming-soon','short-stories'].includes(String(old.slug||''));
    const requestedTitle=String(b.title).trim().slice(0,100);
    if(isBuiltIn && requestedTitle!==String(old.name||'')){
     return respond(req,{error:'لا يمكن تغيير اسم التصنيف الأساسي؛ يمكن تغيير صورته فقط'},400);
    }

    await env.DB.prepare(
     'UPDATE categories SET name=?,image_url=COALESCE(?,image_url) WHERE id=?'
    ).bind(
     isBuiltIn ? String(old.name||'') : requestedTitle,
     b.image_path||null,
     Number(cid)
    ).run();

    if(
     b.image_path&&
     old.image_url&&
     old.image_url!==b.image_path&&
     /^images\/[0-9a-f-]{36}\.(jpg|png|webp)$/i.test(old.image_url)
    ){
     await env.MEDIA.delete(old.image_url);
    }

    return respond(req,{success:true});
   }

   if(p.startsWith('/api/admin/category/')&&req.method==='DELETE'){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const cid=decodeURIComponent(p.split('/').pop());

    if(!/^\d+$/.test(cid)){
     return respond(req,{error:'التصنيف غير موجود'},404);
    }

    const old=await env.DB.prepare(
     'SELECT id,image_url,slug FROM categories WHERE id=?'
    ).bind(Number(cid)).first();

    if(!old){
     return respond(req,{error:'التصنيف غير موجود'},404);
    }
    if(['coming-soon','short-stories'].includes(String(old.slug||''))){
     return respond(req,{error:'هذا تصنيف أساسي ولا يمكن حذفه'},400);
    }

    const used=await env.DB.prepare(
     'SELECT COUNT(*) AS n FROM stories WHERE category_id=?'
    ).bind(Number(cid)).first();

    if(Number(used?.n||0)>0){
     return respond(req,{
      error:'لا يمكن حذف تصنيف يحتوي على قصص. انقلي القصص إلى تصنيف آخر أو احذفيها أولاً.'
     },409);
    }

    await env.DB.prepare(
     'UPDATE categories SET is_active=0 WHERE id=?'
    ).bind(Number(cid)).run();

    if(
     old.image_url&&
     /^images\/[0-9a-f-]{36}\.(jpg|png|webp)$/i.test(old.image_url)
    ){
     await env.MEDIA.delete(old.image_url);
    }

    return respond(req,{success:true});
   }

   if(p==='/api/admin/story'&&req.method==='POST'){
    if(!(await adminOk(req,env)))return respond(req,{error:'Unauthorized'},401);
    await ensureCategories(env);
    const b=await req.json();
    const title=String(b.title||'').trim();
    const audioPath=String(b.audio_path||'').trim();
    const requestedType=String(b.story_type||'audio');
    const storyType=requestedType==='text'?'text':'audio';
    const mediaType=requestedType==='video'?'video':'audio';
    const videoPath=String(b.video_path||'').trim();
    if(!title||!b.image_path)return respond(req,{error:'العنوان وصورة الغلاف مطلوبان'},400);
    if(mediaType==='video'&&!/^videos\/[a-zA-Z0-9._/-]+\.mp4$/i.test(videoPath))return respond(req,{error:'ملف MP4 مطلوب للقصة المرئية'},400);
    if(storyType==='audio'&&!audioPath&&b.story_type!=='text'){
      // Audio stories without an MP3 retain the existing Coming Soon workflow.
    }
    let requestedCategoryIds;
    try{requestedCategoryIds=await categoryIdsFromBody(env,b);}catch(e){return respond(req,{error:e.message},400);}
    const shortId=await categoryIdBySlug(env,'short-stories');
    const comingId=await categoryIdBySlug(env,'coming-soon');
    const isShort=requestedCategoryIds.includes(shortId);
    if(isShort&&(storyType==='text'||mediaType==='video'||!audioPath))return respond(req,{error:'التصنيف قصص قصيرة مخصص للقصص الصوتية المكتملة في حلقة واحدة'},400);
    const actualCategoryIds=(storyType==='text'||mediaType==='video'||audioPath)?requestedCategoryIds:[comingId];
    const pending=(storyType==='text'||mediaType==='video'||audioPath)?null:JSON.stringify(requestedCategoryIds);
    const requestedTotal=Number(b.total_episodes??1);
    if(!Number.isInteger(requestedTotal)||requestedTotal<1||requestedTotal>999)return respond(req,{error:'عدد الفصول أو الحلقات يجب أن يكون عدداً صحيحاً من 1 إلى 999'},400);
    const total=isShort?1:requestedTotal;
    const status=isShort?'completed':(b.status==='completed'?'completed':'ongoing');
    const result=await env.DB.prepare('INSERT INTO stories (title,description,story_text,first_part_title,category_id,audio_url,story_type,media_type,video_url,image_url,wide_image_url,suggested_image_url,total_episodes,status,character_one_name,character_two_name,character_three_name,character_one_image_url,character_two_image_url,character_three_image_url,views,is_published,pending_category_ids) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,1,?)').bind(
     title.slice(0,180),String(b.description||'').slice(0,5000),String(b.story_text||'').slice(0,200000),String(b.first_part_title||(storyType==='text'?'الفصل الأول':'الحلقة الأولى')).slice(0,180),actualCategoryIds[0],audioPath,storyType,mediaType,videoPath||null,b.image_path,b.wide_image_path||null,b.suggested_image_path||null,total,status,String(b.character_one_name||'البطلة').slice(0,100),String(b.character_two_name||'البطل').slice(0,100),String(b.character_three_name||'شخصية محورية').slice(0,100),b.character_one_image_path||null,b.character_two_image_path||null,b.character_three_image_path||null,pending
    ).run();
    const storyId=Number(result.meta?.last_row_id);
    // The initial text is the actual first chapter, not merely story metadata.
    if(storyType==='text')await ensureTextNovelOpeningChapter(env,storyId,b.story_text,b.first_part_title);
    await saveStoryCategories(env,storyId,actualCategoryIds);
    return respond(req,{success:true,id:storyId,coming_soon:storyType==='audio'&&mediaType==='audio'&&!audioPath});
   }

   if(
    p.startsWith('/api/admin/story/')&&
    ['PUT','DELETE'].includes(req.method)
   ){
    if(!(await adminOk(req,env))){
     return respond(req,{error:'Unauthorized'},401);
    }

    const sid=decodeURIComponent(p.split('/').pop());

    if(!/^\d+$/.test(sid)){
     return respond(req,{error:'القصة غير موجودة'},404);
    }

    const old=await env.DB.prepare(
     'SELECT * FROM stories WHERE id=?'
    ).bind(Number(sid)).first();

    if(!old){
     return respond(req,{error:'القصة غير موجودة'},404);
    }

    if(req.method==='DELETE'){
     const parts=await env.DB.prepare(
      'SELECT audio_url,video_url,image_url FROM story_parts WHERE story_id=?'
     ).bind(Number(sid)).all();

     for(const part of (parts.results||[])){
      for(const key of [part.audio_url,part.image_url]){
       if(key&&/^(audio\/[0-9a-f-]+\.mp3|images\/[0-9a-f-]+\.(jpg|png|webp))$/i.test(key))await env.MEDIA.delete(key);
      }
      if(part.video_url&&env.VIDEO_API_URL&&env.VIDEO_UPLOAD_TOKEN){
       await fetch(String(env.VIDEO_API_URL).replace(/\/$/,'')+'/delete/'+encodeURIComponent(part.video_url),{method:'DELETE',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN}}).catch(()=>{});
      }
     }

     await env.DB.prepare(
      'DELETE FROM story_parts WHERE story_id=?'
     ).bind(Number(sid)).run();

     if(old.video_url&&env.VIDEO_API_URL&&env.VIDEO_UPLOAD_TOKEN){
      await fetch(String(env.VIDEO_API_URL).replace(/\/$/,'')+'/delete/'+encodeURIComponent(old.video_url),{method:'DELETE',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN}}).catch(()=>{});
     }
     await env.DB.prepare(
      'DELETE FROM stories WHERE id=?'
     ).bind(Number(sid)).run();

     for(const key of [
      old.audio_url,
      old.image_url,
      old.wide_image_url,
      old.suggested_image_url
     ]){
      if(
       key&&
       /^(audio|images)\/[0-9a-f-]+\.(mp3|jpg|png|webp)$/i.test(key)
      ){
       await env.MEDIA.delete(key);
      }
     }

     return respond(req,{success:true});
    }

    await ensureCategories(env);
    const b=await req.json();
    const title=String(b.title||old.title).trim();
    let requestedCategoryIds;
    try{
     const fallbackIds=(!String(old.audio_url||'').trim()&&old.pending_category_ids)
      ? JSON.parse(old.pending_category_ids)
      : [old.category_id];
     requestedCategoryIds=await categoryIdsFromBody(env,(b.category_ids||b.category_id)?b:{category_ids:fallbackIds});
    }catch(e){return respond(req,{error:e.message},400);}
    if(!title)return respond(req,{error:'العنوان مطلوب'},400);
    const audioPath=String(b.audio_path??old.audio_url??'').trim();
    const requestedType=String(b.story_type??(old.media_type==='video'?'video':old.story_type??'audio'));
    const storyType=requestedType==='text'?'text':'audio';
    const mediaType=requestedType==='video'?'video':'audio';
    const videoPath=String(b.video_path??old.video_url??'').trim();
    if(mediaType==='video'&&!/^videos\/[a-zA-Z0-9._/-]+\.mp4$/i.test(videoPath))return respond(req,{error:'ملف MP4 مطلوب للقصة المرئية'},400);
    if(storyType!==String(old.story_type||'audio')||mediaType!==String(old.media_type||'audio')){
     const existingParts=await env.DB.prepare('SELECT COUNT(*) AS n FROM story_parts WHERE story_id=?').bind(Number(sid)).first();
     if(Number(existingParts?.n||0)>0)return respond(req,{error:'لا يمكن تغيير نوع المحتوى بعد إضافة فصول أو حلقات. أنشئي قصة جديدة بالنوع المطلوب.'},400);
    }
    const shortId=await categoryIdBySlug(env,'short-stories');
    const comingId=await categoryIdBySlug(env,'coming-soon');
    const isShort=requestedCategoryIds.includes(shortId);
    if(isShort&&(storyType==='text'||mediaType==='video'||!audioPath))return respond(req,{error:'التصنيف قصص قصيرة مخصص للقصص الصوتية المكتملة في حلقة واحدة'},400);
    const actualCategoryIds=(storyType==='text'||mediaType==='video'||audioPath)?requestedCategoryIds:[comingId];
    const pending=(storyType==='text'||mediaType==='video'||audioPath)?null:JSON.stringify(requestedCategoryIds);
    const requestedTotal=Number(b.total_episodes??old.total_episodes??1);
    if(!Number.isInteger(requestedTotal)||requestedTotal<1||requestedTotal>999){
     return respond(req,{error:'عدد الفصول أو الحلقات يجب أن يكون عدداً صحيحاً من 1 إلى 999'},400);
    }
    const total=isShort?1:requestedTotal;
    const status=isShort?'completed':(b.status==='completed'?'completed':(b.status==='ongoing'?'ongoing':(old.status||'ongoing')));

    await env.DB.prepare(
     'UPDATE stories SET title=?,description=?,story_text=?,first_part_title=?,category_id=?,audio_url=?,story_type=?,media_type=?,video_url=?,image_url=?,wide_image_url=?,suggested_image_url=?,total_episodes=?,status=?,character_one_name=?,character_two_name=?,character_three_name=?,character_one_image_url=?,character_two_image_url=?,character_three_image_url=?,pending_category_ids=?,updated_at=CURRENT_TIMESTAMP WHERE id=?'
    ).bind(
     title.slice(0,180),
     String(b.description??old.description??'').slice(0,5000),String(b.story_text??old.story_text??'').slice(0,200000),String(b.first_part_title??old.first_part_title??(storyType==='text'?'الفصل الأول':'الحلقة الأولى')).slice(0,180),
     Number(actualCategoryIds[0]),audioPath,storyType,mediaType,videoPath||null,b.image_path||old.image_url,b.wide_image_path||old.wide_image_url||null,b.suggested_image_path||old.suggested_image_url||null,
     total,status,String(b.character_one_name??old.character_one_name??'البطلة').slice(0,100),String(b.character_two_name??old.character_two_name??'البطل').slice(0,100),String(b.character_three_name??old.character_three_name??'شخصية محورية').slice(0,100),
     (Object.prototype.hasOwnProperty.call(b,'character_one_image_path')?b.character_one_image_path:old.character_one_image_url)||null,(Object.prototype.hasOwnProperty.call(b,'character_two_image_path')?b.character_two_image_path:old.character_two_image_url)||null,(Object.prototype.hasOwnProperty.call(b,'character_three_image_path')?b.character_three_image_path:old.character_three_image_url)||null,pending,Number(sid)
    ).run();
    if(storyType==='text' && b.first_part_title){
     await env.DB.prepare(`UPDATE story_parts SET title=? WHERE id=(
      SELECT id FROM story_parts WHERE story_id=? AND is_side_episode=0 ORDER BY part_number,id LIMIT 1
     )`).bind(String(b.first_part_title).slice(0,180),Number(sid)).run();
    }
    await saveStoryCategories(env,Number(sid),actualCategoryIds);
    if(old.video_url&&videoPath!==old.video_url&&env.VIDEO_API_URL&&env.VIDEO_UPLOAD_TOKEN){
     await fetch(String(env.VIDEO_API_URL).replace(/\/$/,'')+'/delete/'+encodeURIComponent(old.video_url),{method:'DELETE',headers:{'Authorization':'Bearer '+env.VIDEO_UPLOAD_TOKEN}}).catch(()=>{});
    }

    for(const key of [
     b.audio_path&&b.audio_path!==old.audio_url?old.audio_url:null,
     b.image_path&&b.image_path!==old.image_url?old.image_url:null,
     b.wide_image_path&&b.wide_image_path!==old.wide_image_url?old.wide_image_url:null,
     b.suggested_image_path&&b.suggested_image_path!==old.suggested_image_url?old.suggested_image_url:null,
      // Character portraits may be shared with other stories; clearing a portrait removes only this story's reference.
    ]){
     if(key)await env.MEDIA.delete(key);
    }

    return respond(req,{success:true});
   }

   if(p==='/api/analytics/event'&&req.method==='POST'){
    const body=await req.json();
    const storyId=Number(body.story_id||0);
    const episodeId=String(body.episode_id||'').slice(0,80);
    const visitorId=String(body.visitor_id||'').slice(0,100);
    const eventType=String(body.event_type||'');
    if(!Number.isInteger(storyId)||storyId<1||!['story_open','episode_play','episode_complete','favorite_add','favorite_remove','episode_next'].includes(eventType))return respond(req,{error:'Invalid analytics event'},400);
    if(!/^[a-zA-Z0-9-]{20,100}$/.test(visitorId))return respond(req,{error:'Invalid visitor'},400);
    const visitor=await resolveEngagementVisitor(env,visitorId);
    const identity=await requestIdentity(req,visitorId);
    // Bound both a device identity and its network source; duplicates are
    // suppressed briefly without treating normal playback as ad activity.
    if(!(await rateLimit(env,identity.ipKey+':analytics',120,60)) ||
       !(await rateLimit(env,identity.visitorKey+':analytics',60,60)))
      return respond(req,{error:'Too many analytics events'},429);
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS analytics_event_dedup(
      dedup_key TEXT NOT NULL,bucket INTEGER NOT NULL,PRIMARY KEY(dedup_key,bucket))`).run();
    const dedupKey=await sha256Hex([visitor,eventType,storyId,episodeId].join('|'));
    const bucket=Math.floor(Date.now()/10000);
    const inserted=await env.DB.prepare('INSERT OR IGNORE INTO analytics_event_dedup(dedup_key,bucket) VALUES(?,?) RETURNING dedup_key').bind(dedupKey,bucket).first();
    if(!inserted)return respond(req,{success:true,duplicate:true});
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS audience_events(
      id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,event_type TEXT NOT NULL,
      story_id INTEGER NOT NULL DEFAULT 0,episode_id TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_audience_events_visitor_time ON audience_events(visitor_id,created_at)`).run();
    await env.DB.prepare(`INSERT INTO audience_events(visitor_id,event_type,story_id,episode_id) VALUES(?,?,?,?)`).bind(visitor,eventType,storyId,episodeId).run();
    await env.DB.prepare(`UPDATE audience_sessions SET last_story_id=?,last_episode_id=?,last_event=?,last_seen=CURRENT_TIMESTAMP WHERE visitor_id=?`).bind(storyId,episodeId,eventType,visitor).run().catch(()=>{});
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS story_analytics_events(
      id INTEGER PRIMARY KEY AUTOINCREMENT,story_id INTEGER NOT NULL,episode_id TEXT NOT NULL DEFAULT '',
      visitor_id TEXT NOT NULL DEFAULT '',event_type TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_story_analytics_story_time ON story_analytics_events(story_id,created_at)').run();
    await env.DB.prepare('INSERT INTO story_analytics_events(story_id,episode_id,visitor_id,event_type) VALUES(?,?,?,?)').bind(storyId,episodeId,visitorId,eventType).run();

    // Character-support reminders: once after both episode 1 and 2 have been
    // explicitly played, and once more when the final episode is played.
    if(eventType==='episode_play'){
     await env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_support_prompt_v2_state(
      visitor_id TEXT NOT NULL,story_id INTEGER NOT NULL,first_pair_sent INTEGER NOT NULL DEFAULT 0,
      final_sent INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(visitor_id,story_id))`).run();
     await env.DB.prepare(`CREATE TABLE IF NOT EXISTS character_support_prompt_v2_plays(
      visitor_id TEXT NOT NULL,story_id INTEGER NOT NULL,episode_id TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(visitor_id,story_id,episode_id))`).run();
     await env.DB.prepare(`INSERT OR IGNORE INTO character_support_prompt_v2_state(visitor_id,story_id) VALUES(?,?)`).bind(visitor,storyId).run();
     await env.DB.prepare(`INSERT OR IGNORE INTO character_support_prompt_v2_plays(visitor_id,story_id,episode_id) VALUES(?,?,?)`).bind(visitor,storyId,episodeId||'').run();
     const played=await env.DB.prepare(`SELECT
      MAX(CASE WHEN p.episode_id='' OR p.episode_id=? THEN 1 ELSE 0 END) AS played_first,
      MAX(CASE WHEN sp.part_number=1 THEN 1 ELSE 0 END) AS played_second
      FROM character_support_prompt_v2_plays p
      LEFT JOIN story_parts sp ON CAST(sp.id AS TEXT)=p.episode_id AND sp.story_id=p.story_id
      WHERE p.visitor_id=? AND p.story_id=?`).bind('main-'+String(storyId),visitor,storyId).first();
     const story=await env.DB.prepare('SELECT title,total_episodes,character_one_image_url,character_two_image_url,character_three_image_url FROM stories WHERE id=?').bind(storyId).first();
     const parts=await env.DB.prepare('SELECT id FROM story_parts WHERE story_id=? AND is_published=1 ORDER BY part_number DESC,id DESC LIMIT 1').bind(storyId).first();
     const isFinal=parts ? String(parts.id)===episodeId : episodeId==='main-'+String(storyId);
     const state=await env.DB.prepare('SELECT first_pair_sent,final_sent FROM character_support_prompt_v2_state WHERE visitor_id=? AND story_id=?').bind(visitor,storyId).first();
     const shouldSendPair=Number(played?.played_first||0)===1 && Number(played?.played_second||0)===1 && Number(state?.first_pair_sent||0)===0;
     const shouldSendFinal=isFinal && Number(state?.final_sent||0)===0;
     if(shouldSendPair||shouldSendFinal){
      const storyTitle=String(story?.title||'قصتك المفضلة');
      const title=storyTitle;
      const body='شخصيتك المفضلة تنتظر دعمك ❤️';
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS user_notifications(
       id INTEGER PRIMARY KEY AUTOINCREMENT,visitor_id TEXT NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
       type TEXT NOT NULL DEFAULT 'general',sender_name TEXT NOT NULL DEFAULT 'Dramio',
       sender_avatar TEXT NOT NULL DEFAULT 'app',story_id TEXT,comment_id TEXT,
       created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`).run();
      const notificationColumns=await env.DB.prepare('PRAGMA table_info(user_notifications)').all();
      for(const column of ['story_id','comment_id'])if(!(notificationColumns.results||[]).some(c=>c.name===column))await env.DB.prepare(`ALTER TABLE user_notifications ADD COLUMN ${column} TEXT`).run();
      await env.DB.prepare(`INSERT INTO user_notifications(visitor_id,title,body,type,sender_name,sender_avatar,story_id)
       VALUES(?,?,?,'character_support','Dramio','app',?)`).bind(visitor,title,body,String(storyId)).run();
      await sendPushToVisitor(env,visitor,title,body,'character_support',{story_id:String(storyId)})
       .catch(error=>console.error('Character support reminder push failed:',error?.message||error));
      await env.DB.prepare(`UPDATE character_support_prompt_v2_state SET first_pair_sent=CASE WHEN ? THEN 1 ELSE first_pair_sent END,
       final_sent=CASE WHEN ? THEN 1 ELSE final_sent END WHERE visitor_id=? AND story_id=?`)
       .bind(shouldSendPair?1:0,shouldSendFinal?1:0,visitor,storyId).run();
     }
    }
    return respond(req,{success:true});
   }

   if(p.startsWith('/api/view/')&&req.method==='POST'){
    const sid=decodeURIComponent(p.split('/').pop());

    if(!/^\d+$/.test(sid)){
     return respond(req,{error:'القصة غير موجودة'},404);
    }

    const visitorId=String(req.headers.get('X-Visitor-ID')||'').slice(0,100);
    const identity=await requestIdentity(req,visitorId);
    if(!(await rateLimit(env,identity.ipKey+':views',120,60)) ||
       (identity.visitorKey && !(await rateLimit(env,identity.visitorKey+':views:'+sid,1,1800))))
     return respond(req,{error:'View limit reached'},429);

    const r=await env.DB.prepare(
     'UPDATE stories SET views=views+1 WHERE id=? AND is_published=1 RETURNING views'
    ).bind(Number(sid)).first();

    if(!r){
     return respond(req,{error:'القصة غير موجودة'},404);
    }

    return respond(req,{success:true,views:r.views});
   }

   return respond(req,{error:'Not found'},404);

  }catch(e){
   return respond(req,{error:e?.message||'Server error'},500);
  }
 },
 async scheduled(event,env,ctx){
  // No scheduled character-post publishing; the feature was removed.
 }
};
