const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, 'sekaru.db'));
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS guilds (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  icon TEXT DEFAULT '🛡️',
  accent TEXT DEFAULT '#C2541F',
  desc TEXT DEFAULT '',
  wa TEXT DEFAULT '',
  sort_order INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ranks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  icon TEXT DEFAULT '🎖️',
  perms TEXT DEFAULT '{}',
  sort_order INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS members (
  id TEXT PRIMARY KEY,
  nickname TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  phone TEXT,
  guild_id TEXT,
  rank_id TEXT DEFAULT 'r_member',
  coins INTEGER DEFAULT 100,
  inventory TEXT DEFAULT '[]',
  created_at INTEGER DEFAULT (strftime('%s','now')),
  FOREIGN KEY(guild_id) REFERENCES guilds(id),
  FOREIGN KEY(rank_id) REFERENCES ranks(id)
);

CREATE TABLE IF NOT EXISTS shop_items (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  icon TEXT DEFAULT '🎁',
  desc TEXT DEFAULT '',
  price INTEGER DEFAULT 10,
  sort_order INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS hierarchy (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  name TEXT DEFAULT '—',
  desc TEXT DEFAULT '',
  icon TEXT DEFAULT '⚜️',
  color TEXT DEFAULT '#F4C95D',
  sort_order INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  day TEXT, month TEXT, title TEXT, desc TEXT,
  sort_order INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT
);
`);

function seedIfEmpty() {
  const guildCount = db.prepare('SELECT COUNT(*) c FROM guilds').get().c;
  if (guildCount === 0) {
    const insGuild = db.prepare('INSERT INTO guilds (id,name,icon,accent,desc,wa,sort_order) VALUES (?,?,?,?,?,?,?)');
    const guilds = [
      ['a', 'نقابة الأنمي', '🎴', '#C2541F', 'مناقشات الحلقات الجديدة والترشيحات الأسبوعية', '', 0],
      ['m', 'نقابة المانجا', '📖', '#F4C95D', 'تتبّع الفصول الجديدة ونقاشات الحبكة', '', 1],
      ['s', 'نقابة الرياضة', '⚽', '#8B5A2B', 'متابعة المباريات وتحديات التوقع', '', 2],
      ['g', 'نقابة الألعاب', '🎮', '#C2541F', 'فرق منافسات وبطولات داخلية', '', 3],
    ];
    guilds.forEach(g => insGuild.run(...g));
  }

  const rankCount = db.prepare('SELECT COUNT(*) c FROM ranks').get().c;
  if (rankCount === 0) {
    const insRank = db.prepare('INSERT INTO ranks (id,name,icon,perms,sort_order) VALUES (?,?,?,?,?)');
    insRank.run('r_founder', 'مؤسس', '👑', JSON.stringify({admin_access:true,manage_ranks:true,manage_members:true,manage_guilds:true,manage_shop:true,manage_bank:true,manage_logo:true,edit_mode:true,manage_hierarchy:true}), 0);
    insRank.run('r_admin', 'إدارة عليا', '⚜️', JSON.stringify({admin_access:true,manage_members:true,manage_shop:true,manage_bank:true,edit_mode:true}), 1);
    insRank.run('r_member', 'عضو', '👤', JSON.stringify({}), 2);
  }

  const shopCount = db.prepare('SELECT COUNT(*) c FROM shop_items').get().c;
  if (shopCount === 0) {
    const insShop = db.prepare('INSERT INTO shop_items (id,name,icon,desc,price,sort_order) VALUES (?,?,?,?,?,?)');
    const items = [
      ['sh1', 'وسام ذهبي', '🏅', 'وسام يظهر بجانب اسمك', 50, 0],
      ['sh2', 'تاج المملكة', '👑', 'تاج ملكي لصفحة حسابك', 120, 1],
      ['sh3', 'خلفية خاصة', '🖼️', 'خلفية لصفحتك', 80, 2],
      ['sh4', 'لقب مميز', '✨', 'لقب تحت اسمك', 200, 3],
      ['sh5', 'رتبة نجم', '⭐', 'نجمة بجانب اسمك', 150, 4],
    ];
    items.forEach(i => insShop.run(...i));
  }

  const hierCount = db.prepare('SELECT COUNT(*) c FROM hierarchy').get().c;
  if (hierCount === 0) {
    const insHier = db.prepare('INSERT INTO hierarchy (title,name,desc,icon,color,sort_order) VALUES (?,?,?,?,?,?)');
    const hier = [
      ['لورد المملكة', '—', 'المؤسس والقائد الأعلى', '👑', '#F4C95D', 0],
      ['نائب اللورد', '—', 'المسؤول عن النقابات', '⚜️', '#D9A83E', 1],
      ['مستشار المملكة', '—', 'المستشار الاستراتيجي', '📜', '#C2541F', 2],
      ['جنرال الإدارة العليا', '—', 'يدير العمليات اليومية', '⚔️', '#8B5A2B', 3],
    ];
    hier.forEach(h => insHier.run(...h));
  }

  const evCount = db.prepare('SELECT COUNT(*) c FROM events').get().c;
  if (evCount === 0) {
    const insEv = db.prepare('INSERT INTO events (day,month,title,desc,sort_order) VALUES (?,?,?,?,?)');
    const evs = [
      ['15', 'يوليو', 'بطولة الأنمي', 'مشاهدة جماعية', 0],
      ['22', 'يوليو', 'ليلة الألعاب', 'بطولة أونلاين', 1],
      ['5', 'أغسطس', 'لقاء الرياضة', 'مناقشة الأحداث', 2],
    ];
    evs.forEach(e => insEv.run(...e));
  }

  const logoExists = db.prepare("SELECT 1 FROM settings WHERE key='logo'").get();
  if (!logoExists) db.prepare('INSERT INTO settings (key,value) VALUES (?,?)').run('logo', '');
}

seedIfEmpty();

module.exports = db;
