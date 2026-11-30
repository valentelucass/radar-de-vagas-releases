import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFile, readdir } from 'node:fs/promises'

const version = process.env.GITHUB_REF_NAME?.match(/^entrega\/v(\d+\.\d+\.\d+)$/)?.[1]
assert.ok(version, 'Nome da entrega inválido')
const installer = `Radar-de-Vagas-Windows-x64.exe`
const files = await readdir('pacote', { withFileTypes: true })
assert.ok(files.every(file => file.isFile()))
assert.deepEqual(files.map(file => file.name).sort(), [installer, installer + '.sig', 'latest.json'].sort())
const bytes = await readFile('pacote/' + installer)
const signature = (await readFile('pacote/' + installer + '.sig', 'utf8')).trim()
const manifest = JSON.parse(await readFile('pacote/latest.json', 'utf8'))
assert.equal(manifest.version, version)
assert.deepEqual(Object.keys(manifest.platforms).sort(), ['windows-x86_64', 'windows-x86_64-nsis'])
for (const platform of Object.values(manifest.platforms)) {
  assert.equal(platform.url, `https://github.com/valentelucass/radar-de-vagas-releases/releases/download/v${version}/${installer}`)
  assert.equal(platform.signature, signature)
}

// Chave pública do atualizador Tauri distribuída com o aplicativo.
const key = Buffer.from('RWTjiDQ6nNrYBhEyKbK3AvsuEngX14QUtbR+byRSUtm+c72Gxib3sB8S', 'base64')
const lines = Buffer.from(signature, 'base64').toString('utf8').split(/\r?\n/)
const signed = Buffer.from(lines[1], 'base64')
assert.equal(signed.length, 74)
assert.ok(key.subarray(2, 10).equals(signed.subarray(2, 10)))
const algorithm = signed.toString('ascii', 0, 2)
assert.ok(['Ed', 'ED'].includes(algorithm))
const payload = algorithm === 'ED' ? createHash('blake2b512').update(bytes).digest() : bytes
const publicKey = createPublicKey({format: 'der', type: 'spki',
  key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), key.subarray(10)])})
assert.ok(verify(null, payload, publicKey, signed.subarray(10)), 'Assinatura do instalador inválida')
const prefix = 'trusted comment: '
assert.ok(lines[2].startsWith(prefix))
const comment = lines[2].slice(prefix.length)
assert.ok(comment.split('\t').includes('app-version:' + version), 'Versão assinada diferente da release')
assert.ok(verify(null, Buffer.concat([signed.subarray(10), Buffer.from(comment)]),
  publicKey, Buffer.from(lines[3], 'base64')), 'Assinatura da versão inválida')
