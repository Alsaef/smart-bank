const crypto=require('crypto')

let generateJsonToken=crypto.randomBytes(64).toString('hex')
console.log(generateJsonToken);  