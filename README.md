const express = require('express');
const bcrypt = require('bcryptjs');
const db = require('./db');
const {
  signMemberToken,
  signAdminToken,
  ADMIN_PASSWORD,
  requireMember,
} = require('./auth');

const router = express.Router();

function getRank(rankId) {
  if (!rankId) return null;
  return db.prepare('SELECT * FROM ranks WHERE id=?').get(rankId);
}

function rankPerms(rankId) {
  const r = getRank(rankId);
  if (!r) return {};
  try { return JSON.parse(r.perms || '{}'); } catch { return {}; }
}

function memberHasPerm(memberId, perm) {
  const m = db.prepare('SELECT rank_id FROM members WHERE id=?').get(memberId);
  if (!m) return false;
  return !!rankPerms(m.rank_id)[perm];
}

// Caller is either admin (full access) or a member with the given perm.
function authorize(req, res, perm) {
  if (!req.auth) { res.status(401).json({ error: 'غير مصرح' }); return false; }
  if (req.auth.type === 'admin') return true;
  if (req.auth.type === 'member' && memberHasPerm(req.auth.sub, perm)) return true;
  res.status(403).json({ error: 'لا تملك صلاحية لهذا الإجراء' });
  return false;
}

function publicMember(m) {
  if (!m) return null;
  return {
    id: m.id,
    nickname: m.nickname,
    phone: m.phone,
    guildId: m.guild_id,
    rankId: m.rank_id,
    coins: m.coins,
    inventory: JSON.parse(m.inventory || '[]'),
  };
}

// ===================== PUBLIC: bootstrap =====================
router.get('/state', (req, res) => {
  const guilds = db.prepare('SELECT * FROM guilds ORDER BY sort_order').all()
    .map(g => ({ id: g.id, name: g.name, icon: g.icon, accent: g.accent, desc: g.desc, wa: g.wa }));
  const ranks = db.prepare('SELECT * FROM ranks ORDER BY sort_order').all()
    .map(r => ({ id: r.id, name: r.name, icon: r.icon, perms: JSON.parse(r.perms || '{}') }));
  const hierarchy = db.prepare('SELECT * FROM hierarchy ORDER BY sort_order').all();
  const events = db.prepare('SELECT * FROM events ORDER BY sort_order').all();
  const logo = db.prepare("SELECT value FROM settings WHERE key='logo'").get();
  const memberCountByGuild = {};
  db.prepare('SELECT guild_id, COUNT(*) c FROM members GROUP BY guild_id').all()
    .forEach(row => { memberCountByGuild[row.guild_id] = row.c; });
  const totalMembers = db.prepare('SELECT COUNT(*) c FROM members').get().c;

  res.json({
    guilds,
    ranks,
    hierarchy,
    events,
    logo: logo ? logo.value : '',
    memberCountByGuild,
    totalMembers,
  });
});

router.get('/shop', (req, res) => {
  const items = db.prepare('SELECT * FROM shop_items ORDER BY sort_order').all();
  res.json({ items });
});

// ===================== AUTH: member register / login =====================
router.post('/auth/register', async (req, res) => {
  const { nickname, password, phone, guildId } = req.body || {};
  if (!nickname || !password || !phone) {
    return res.status(400).json({ error: 'يرجى تعبئة جميع الحقول' });
  }
  if (String(password).length < 4) {
    return res.status(400).json({ error: 'كلمة السر قصيرة (4 أحرف)' });
  }
  const existing = db.prepare('SELECT 1 FROM members WHERE nickname=?').get(nickname.trim());
  if (existing) return res.status(409).json({ error: 'اللقب مستخدم' });

  const guild = guildId ? db.prepare('SELECT id FROM guilds WHERE id=?').get(guildId) : null;
  const id = 'm_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8);
  const hash = await bcrypt.hash(password, 10);

  db.prepare(`INSERT INTO members (id,nickname,password_hash,phone,guild_id,rank_id,coins,inventory)
              VALUES (?,?,?,?,?,?,?,?)`)
    .run(id, nickname.trim(), hash, phone.trim(), guild ? guild.id : null, 'r_member', 100, '[]');

  const member = db.prepare('SELECT * FROM members WHERE id=?').get(id);
  const token = signMemberToken(member);
  res.json({ token, member: publicMember(member) });
});

router.post('/auth/login', async (req, res) => {
  const { nickname, password } = req.body || {};
  if (!nickname || !password) {
    return res.status(400).json({ error: 'يرجى إدخال اللقب وكلمة السر' });
  }
  const member = db.prepare('SELECT * FROM members WHERE nickname=?').get(nickname.trim());
  if (!member) return res.status(401).json({ error: 'اللقب أو كلمة السر غير صحيحة' });
  const ok = await bcrypt.compare(password, member.password_hash);
  if (!ok) return res.status(401).json({ error: 'اللقب أو كلمة السر غير صحيحة' });
  const token = signMemberToken(member);
  res.json({ token, member: publicMember(member) });
});

router.get('/auth/me', requireMember, (req, res) => {
  const member = db.prepare('SELECT * FROM members WHERE id=?').get(req.auth.sub);
  if (!member) return res.status(404).json({ error: 'غير موجود' });
  res.json({ member: publicMember(member) });
});

// Admin login via master password -> behaves like admin (full access)
router.post('/auth/admin-login', (req, res) => {
  const { password } = req.body || {};
  if (password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: 'كلمة السر غير صحيحة' });
  }
  const token = signAdminToken();
  res.json({ token });
});

// Admin login via member account that has admin_access permission
router.post('/auth/admin-member-login', async (req, res) => {
  const { nickname, password } = req.body || {};
  if (!nickname || !password) return res.status(400).json({ error: 'أدخل اللقب وكلمة السر' });
  const member = db.prepare('SELECT * FROM members WHERE nickname=?').get(nickname.trim());
  if (!member) return res.status(401).json({ error: 'اللقب أو كلمة السر غير صحيحة' });
  const ok = await bcrypt.compare(password, member.password_hash);
  if (!ok) return res.status(401).json({ error: 'اللقب أو كلمة السر غير صحيحة' });
  if (!rankPerms(member.rank_id).admin_access) {
    return res.status(403).json({ error: 'حسابك ليس لديه صلاحية الدخول' });
  }
  const token = signMemberToken(member);
  res.json({ token, member: publicMember(member) });
});

// ===================== SHOP: buy item =====================
router.post('/shop/buy', requireMember, (req, res) => {
  const { itemId } = req.body || {};
  const item = db.prepare('SELECT * FROM shop_items WHERE id=?').get(itemId);
  if (!item) return res.status(404).json({ error: 'العنصر غير موجود' });
  const member = db.prepare('SELECT * FROM members WHERE id=?').get(req.auth.sub);
  const inventory = JSON.parse(member.inventory || '[]');
  if (inventory.some(i => i.id === itemId)) return res.status(409).json({ error: 'مملوك مسبقاً' });
  if ((member.coins || 0) < item.price) return res.status(400).json({ error: 'رصيد غير كاف' });

  inventory.push({ id: itemId });
  const newCoins = member.coins - item.price;
  db.prepare('UPDATE members SET coins=?, inventory=? WHERE id=?')
    .run(newCoins, JSON.stringify(inventory), member.id);

  res.json({ message: '✅ تم شراء ' + item.name, coins: newCoins, inventory });
});

// ===================== BANK: leaderboard =====================
router.get('/bank', (req, res) => {
  const members = db.prepare('SELECT id, nickname, guild_id, coins FROM members').all();
  const guilds = db.prepare('SELECT * FROM guilds ORDER BY sort_order').all();
  const topFive = [...members].sort((a, b) => (b.coins || 0) - (a.coins || 0)).slice(0, 5)
    .map(m => ({ id: m.id, nickname: m.nickname, coins: m.coins }));

  const byGuild = guilds
    .map(g => {
      const gm = members.filter(m => m.guild_id === g.id);
      if (gm.length === 0) return null;
      return {
        id: g.id, name: g.name, icon: g.icon, accent: g.accent,
        total: gm.reduce((a, m) => a + (m.coins || 0), 0),
        members: gm.map(m => ({ id: m.id, nickname: m.nickname, coins: m.coins })),
      };
    })
    .filter(Boolean);

  res.json({ topFive, byGuild, totalMembers: members.length });
});

// ===================== ADMIN-PROTECTED ROUTES =====================

// --- Logo ---
router.post('/admin/logo', (req, res) => {
  if (!authorize(req, res, 'manage_logo')) return;
  const { dataUrl } = req.body || {};
  db.prepare("INSERT INTO settings (key,value) VALUES ('logo',?) ON CONFLICT(key) DO UPDATE SET value=?")
    .run(dataUrl || '', dataUrl || '');
  res.json({ logo: dataUrl || '' });
});

// --- Guilds CRUD ---
router.post('/admin/guilds', (req, res) => {
  if (!authorize(req, res, 'manage_guilds')) return;
  const { name, icon, desc, wa, accent } = req.body || {};
  if (!name || !name.trim()) return res.status(400).json({ error: 'أدخل اسم النقابة' });
  const id = 'g_' + Date.now();
  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order),-1) m FROM guilds').get().m;
  db.prepare('INSERT INTO guilds (id,name,icon,accent,desc,wa,sort_order) VALUES (?,?,?,?,?,?,?)')
    .run(id, name.trim(), icon || '🛡️', accent || '#C2541F', desc || '', wa || '', maxOrder + 1);
  res.json({ ok: true, id });
});

router.put('/admin/guilds/:id', (req, res) => {
  if (!authorize(req, res, 'manage_guilds')) return;
  const g = db.prepare('SELECT * FROM guilds WHERE id=?').get(req.params.id);
  if (!g) return res.status(404).json({ error: 'غير موجود' });
  const { name, icon, desc, wa } = req.body || {};
  db.prepare('UPDATE guilds SET name=?, icon=?, desc=?, wa=? WHERE id=?')
    .run(name?.trim() || g.name, icon?.trim() || g.icon, desc ?? g.desc, wa ?? g.wa, g.id);
  res.json({ ok: true });
});

router.delete('/admin/guilds/:id', (req, res) => {
  if (!authorize(req, res, 'manage_guilds')) return;
  const count = db.prepare('SELECT COUNT(*) c FROM guilds').get().c;
  if (count <= 1) return res.status(400).json({ error: 'لا تحذف آخر نقابة' });
  db.prepare('DELETE FROM guilds WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

// --- Members management ---
router.get('/admin/members', (req, res) => {
  if (!authorize(req, res, 'manage_members')) return;
  const members = db.prepare('SELECT * FROM members ORDER BY created_at').all().map(publicMember);
  res.json({ members });
});

router.post('/admin/members/:id/coins', (req, res) => {
  if (!authorize(req, res, 'manage_bank') && !authorize(req, res, 'manage_members')) return;
  const { delta } = req.body || {};
  const d = Number(delta);
  if (isNaN(d)) return res.status(400).json({ error: 'قيمة غير صالحة' });
  const m = db.prepare('SELECT * FROM members WHERE id=?').get(req.params.id);
  if (!m) return res.status(404).json({ error: 'غير موجود' });
  const newCoins = Math.max(0, (m.coins || 0) + d);
  db.prepare('UPDATE members SET coins=? WHERE id=?').run(newCoins, m.id);
  res.json({ ok: true, coins: newCoins });
});

router.delete('/admin/members/:id', (req, res) => {
  if (!authorize(req, res, 'manage_members')) return;
  const m = db.prepare('SELECT * FROM members WHERE id=?').get(req.params.id);
  if (!m) return res.status(404).json({ error: 'غير موجود' });
  db.prepare('DELETE FROM members WHERE id=?').run(req.params.id);
  res.json({ ok: true, nickname: m.nickname });
});

router.put('/admin/members/:id/rank', (req, res) => {
  if (!authorize(req, res, 'manage_members')) return;
  const { rankId } = req.body || {};
  const rank = db.prepare('SELECT * FROM ranks WHERE id=?').get(rankId);
  if (!rank) return res.status(400).json({ error: 'رتبة غير صالحة' });
  const m = db.prepare('SELECT * FROM members WHERE id=?').get(req.params.id);
  if (!m) return res.status(404).json({ error: 'غير موجود' });
  db.prepare('UPDATE members SET rank_id=? WHERE id=?').run(rankId, m.id);
  res.json({ ok: true, rank: { id: rank.id, name: rank.name, icon: rank.icon } });
});

// --- Ranks management ---
router.post('/admin/ranks', (req, res) => {
  if (!authorize(req, res, 'manage_ranks')) return;
  const { name, icon } = req.body || {};
  if (!name || !name.trim()) return res.status(400).json({ error: 'أدخل اسم الرتبة' });
  const id = 'r_' + Date.now();
  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order),-1) m FROM ranks').get().m;
  db.prepare('INSERT INTO ranks (id,name,icon,perms,sort_order) VALUES (?,?,?,?,?)')
    .run(id, name.trim(), icon || '🎖️', '{}', maxOrder + 1);
  res.json({ ok: true, id });
});

router.delete('/admin/ranks/:id', (req, res) => {
  if (!authorize(req, res, 'manage_ranks')) return;
  const count = db.prepare('SELECT COUNT(*) c FROM ranks').get().c;
  if (count <= 1) return res.status(400).json({ error: 'لا تحذف آخر رتبة' });
  db.prepare('DELETE FROM ranks WHERE id=?').run(req.params.id);
  db.prepare("UPDATE members SET rank_id='r_member' WHERE rank_id=?").run(req.params.id);
  res.json({ ok: true });
});

router.put('/admin/ranks/:id/perms', (req, res) => {
  if (!authorize(req, res, 'manage_ranks')) return;
  const { perm } = req.body || {};
  const rank = db.prepare('SELECT * FROM ranks WHERE id=?').get(req.params.id);
  if (!rank) return res.status(404).json({ error: 'غير موجود' });
  const perms = JSON.parse(rank.perms || '{}');
  perms[perm] = !perms[perm];
  db.prepare('UPDATE ranks SET perms=? WHERE id=?').run(JSON.stringify(perms), rank.id);
  res.json({ ok: true, perms });
});

// --- Hierarchy management ---
router.post('/admin/hierarchy', (req, res) => {
  if (!authorize(req, res, 'manage_hierarchy')) return;
  const { title, name } = req.body || {};
  if (!title || !title.trim()) return res.status(400).json({ error: 'أدخل اللقب' });
  const icons = ['⚜️', '📜', '🛡️', '🔮', '🏹'];
  const colors = ['#F4C95D', '#C2541F', '#8B5A2B', '#D9A83E', '#E8714A'];
  const count = db.prepare('SELECT COUNT(*) c FROM hierarchy').get().c;
  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order),-1) m FROM hierarchy').get().m;
  db.prepare('INSERT INTO hierarchy (title,name,desc,icon,color,sort_order) VALUES (?,?,?,?,?,?)')
    .run(title.trim(), name?.trim() || '—', '', icons[count % icons.length], colors[count % colors.length], maxOrder + 1);
  res.json({ ok: true });
});

router.put('/admin/hierarchy/:id', (req, res) => {
  if (!authorize(req, res, 'manage_hierarchy')) return;
  const { field, value } = req.body || {};
  if (!['title', 'name', 'desc'].includes(field)) return res.status(400).json({ error: 'حقل غير صالح' });
  db.prepare(`UPDATE hierarchy SET ${field}=? WHERE id=?`).run(value ?? '', req.params.id);
  res.json({ ok: true });
});

router.delete('/admin/hierarchy/:id', (req, res) => {
  if (!authorize(req, res, 'manage_hierarchy')) return;
  db.prepare('DELETE FROM hierarchy WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

router.post('/admin/hierarchy/:id/move', (req, res) => {
  if (!authorize(req, res, 'manage_hierarchy')) return;
  const { direction } = req.body || {}; // 'up' | 'down'
  const rows = db.prepare('SELECT * FROM hierarchy ORDER BY sort_order').all();
  const idx = rows.findIndex(r => String(r.id) === String(req.params.id));
  if (idx < 0) return res.status(404).json({ error: 'غير موجود' });
  const swapIdx = direction === 'up' ? idx - 1 : idx + 1;
  if (swapIdx < 0 || swapIdx >= rows.length) return res.json({ ok: true });
  const a = rows[idx], b = rows[swapIdx];
  const tmp = a.sort_order;
  db.prepare('UPDATE hierarchy SET sort_order=? WHERE id=?').run(b.sort_order, a.id);
  db.prepare('UPDATE hierarchy SET sort_order=? WHERE id=?').run(tmp, b.id);
  res.json({ ok: true });
});

// --- Shop management ---
router.post('/admin/shop', (req, res) => {
  if (!authorize(req, res, 'manage_shop')) return;
  const { name, icon, desc, price } = req.body || {};
  if (!name || !name.trim()) return res.status(400).json({ error: 'أدخل اسم المنتج' });
  const id = 'sh_' + Date.now();
  const maxOrder = db.prepare('SELECT COALESCE(MAX(sort_order),-1) m FROM shop_items').get().m;
  db.prepare('INSERT INTO shop_items (id,name,icon,desc,price,sort_order) VALUES (?,?,?,?,?,?)')
    .run(id, name.trim(), icon || '🎁', desc || '', Math.max(1, parseInt(price) || 10), maxOrder + 1);
  res.json({ ok: true, id });
});

router.put('/admin/shop/:id', (req, res) => {
  if (!authorize(req, res, 'manage_shop')) return;
  const item = db.prepare('SELECT * FROM shop_items WHERE id=?').get(req.params.id);
  if (!item) return res.status(404).json({ error: 'غير موجود' });
  const { name, icon, desc, price } = req.body || {};
  db.prepare('UPDATE shop_items SET name=?, icon=?, desc=?, price=? WHERE id=?')
    .run(name?.trim() || item.name, icon?.trim() || item.icon, desc ?? item.desc,
         price ? Math.max(1, parseInt(price)) : item.price, item.id);
  res.json({ ok: true });
});

router.delete('/admin/shop/:id', (req, res) => {
  if (!authorize(req, res, 'manage_shop')) return;
  db.prepare('DELETE FROM shop_items WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

// --- Bank: bulk add coins to guild ---
router.post('/admin/bank/guild/:guildId/add', (req, res) => {
  if (!authorize(req, res, 'manage_bank')) return;
  const amount = parseInt(req.body?.amount) || 10;
  if (amount <= 0) return res.status(400).json({ error: 'قيمة غير صالحة' });
  db.prepare('UPDATE members SET coins = coins + ? WHERE guild_id=?').run(amount, req.params.guildId);
  res.json({ ok: true });
});

module.exports = router;
