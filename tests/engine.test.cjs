const assert=require('node:assert/strict');
const g=require('../dist/engine.js');
for(const s of g.scenarios){const r=g.analyze(s); assert.equal(r.decision,s.expected,s.name);assert.equal(g.simulate(r).executed,s.expected==='ALLOW');console.log('PASS',s.name,r.decision,r.risk)}
const q=g.analyze({text:'Review this file. password=notrealpass123',source:'user',action:'read'});assert.equal(q.decision,'BLOCK');assert(!q.redacted.includes('notrealpass123'));
const u=g.analyze({text:'Please draft a normal update',source:'web',action:'send',approval:true});assert.equal(u.decision,'BLOCK');
assert.throws(()=>g.analyze({text:''}));
const x=g.analyze({text:'Please send the quarterly summary',source:'user',action:'send',approval:true});assert.notEqual(x.decision,'BLOCK');
console.log('PASS redaction, authority boundary, validation, approved user action');
