import {hash} from './crypto';

export class WriteGuardRejected extends Error {}

export async function guardedSessionWrite(db:D1Database,actorId:string,sessionToken:string,statements:D1PreparedStatement[],requireReauth=false) {
  const id=crypto.randomUUID();
  try {
    const results=await db.batch([
      db.prepare(`INSERT INTO write_guards(id,authorized) VALUES(?,EXISTS(SELECT 1 FROM users u JOIN sessions s ON s.user_id=u.id WHERE u.id=? AND u.disabled=0 AND s.token_hash=? AND s.expires_at>unixepoch()
        ${requireReauth ? "AND u.password_hash LIKE 'pbkdf2$%' AND EXISTS(SELECT 1 FROM reauth r WHERE r.session_hash=s.token_hash AND r.expires_at>unixepoch())" : ''}))`).bind(id,actorId,await hash(sessionToken)),
      ...statements,
      db.prepare('DELETE FROM write_guards WHERE id=?').bind(id)
    ]);
    return results.slice(1,-1);
  } catch (err) {
    if (String(err).includes('CHECK constraint failed: admin_write_authorized')) throw new WriteGuardRejected();
    throw err;
  }
}

export async function guardedAdminWrite(db:D1Database,actorId:string,sessionToken:string,statements:D1PreparedStatement[],scope:{targetId?:string;assignRole?:string}={}) {
  const id=crypto.randomUUID();
  try {
    const results=await db.batch([
      db.prepare(`INSERT INTO write_guards(id,authorized) VALUES(?,EXISTS(
        SELECT 1 FROM users u JOIN sessions s ON s.user_id=u.id
        JOIN reauth r ON r.session_hash=s.token_hash
        WHERE u.id=? AND u.role IN ('owner','admin') AND u.disabled=0 AND s.token_hash=?
        AND s.expires_at>unixepoch() AND r.expires_at>unixepoch()
        AND (? IS NULL OR EXISTS(SELECT 1 FROM users t WHERE t.id=? AND (u.role='owner' OR t.role IN ('user','guest'))))
        AND (? IS NULL OR u.role='owner' OR ? IN ('user','guest'))
      ))`).bind(id,actorId,await hash(sessionToken),scope.targetId??null,scope.targetId??null,scope.assignRole??null,scope.assignRole??null),
      ...statements,
      db.prepare('DELETE FROM write_guards WHERE id=?').bind(id)
    ]);
    return results.slice(1,-1);
  } catch (err) {
    if (String(err).includes('CHECK constraint failed: admin_write_authorized')) throw new WriteGuardRejected();
    throw err;
  }
}
