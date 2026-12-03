// Local-only demo bootstrap. Refuses to overwrite existing credentials or seed SQL.
import {generateKeyPairSync,randomBytes,pbkdf2Sync} from 'node:crypto';
import {writeFileSync,existsSync} from 'node:fs';
import { isStrongPassword } from '../src/password-policy.mjs';
if (existsSync('.dev.vars') || existsSync('bootstrap.sql')) throw new Error('Existing local configuration found; refusing to overwrite');
let password;
do { password = randomBytes(18).toString('base64url'); } while (!isStrongPassword(password));
const salt=randomBytes(32).toString('base64url');
const hash='pbkdf2$100000$'+salt+'$'+pbkdf2Sync(password,salt,100000,32,'sha256').toString('base64url');
const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
writeFileSync('.dev.vars',"SIGNING_JWK='"+JSON.stringify(privateKey.export({format:'jwk'}))+"'\n",{flag:'wx',mode:0o600});
writeFileSync('bootstrap.sql',"INSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES('demo-admin','admin@example.com','演示管理员','"+hash+"','demo_admin','演示管理员','owner');\nINSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES('demo-user','user@example.com','普通用户示例','!','demo_user','普通用户示例','user');\nINSERT INTO users(id,email,name,password_hash,username,nickname,role) VALUES('demo-guest','guest@example.com','访客示例','!','demo_guest','访客示例','guest');\nINSERT INTO clients(id,name,redirect_uris) VALUES('demo-app','演示应用','[\"http://localhost:3000/callback\"]');\n",{flag:'wx',mode:0o600});
console.log('Local demo account: admin@example.com');
console.log('Demo password: '+password);
