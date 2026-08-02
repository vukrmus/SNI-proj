import { Router } from 'express';
import { pool } from '../db';
import { requireAuth } from '../middleware/auth';
import { addAudit } from '../audit';

const router = Router();

router.use(requireAuth);

router.get('/search', async (req, res) => {
  const q = String(req.query.q ?? '').trim();
  if (q.length < 2) {
    res.json({ users: [] });
    return;
  }
  const { rows } = await pool.query(
    `SELECT id, username
     FROM users
     WHERE username ILIKE $1 AND id <> $2
     ORDER BY username
     LIMIT 10`,
    [`%${q}%`, req.user!.id]
  );
  res.json({ users: rows });
});

router.get('/:id/public-key', async (req, res) => {
  const { rows } = await pool.query('SELECT id, public_key FROM users WHERE id = $1', [req.params.id]);
  if (rows.length === 0) {
    res.status(404).json({ error: 'user_not_found' });
    return;
  }
  await addAudit('user.public_key.fetched', { userId: req.user!.id, ip: req.ip, details: { targetId: req.params.id } });
  res.json({ publicKey: (rows[0] as { public_key: string }).public_key });
});

export default router;
