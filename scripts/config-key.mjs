import {readFileSync,appendFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
const existing=readFileSync('.dev.vars','utf8');
if (/^CONFIG_ENCRYPTION_KEY=/m.test(existing)) throw new Error('CONFIG_ENCRYPTION_KEY already exists; refusing to rotate it');
appendFileSync('.dev.vars','\nCONFIG_ENCRYPTION_KEY='+randomBytes(32).toString('hex')+'\n',{mode:0o600});
console.log('Local configuration encryption key added to .dev.vars (not printed).');
