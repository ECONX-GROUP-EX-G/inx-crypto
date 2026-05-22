# Push `inx-crypto` to its own GitHub repo

After you pull ClockX locally, you can publish **only** this folder to  
`https://github.com/ECONX-GROUP-EX-G/inx-crypto.git`.

## Option A — copy folder, new git repo (recommended)

```bash
# From your ClockX clone root
cp -r inx-crypto ~/inx-crypto-publish
cd ~/inx-crypto-publish

git init
git add .
git commit -m "first commit"
git branch -M main
git remote add origin https://github.com/ECONX-GROUP-EX-G/inx-crypto.git
git push -u origin main
```

Create an **empty** repo on GitHub first (`ECONX-GROUP-EX-G/inx-crypto`), then push.

## Option B — git subtree split (keeps history in ClockX only)

```bash
cd /path/to/ClockX.econxgroup.com
git subtree split -P inx-crypto -b inx-crypto-only
git push https://github.com/ECONX-GROUP-EX-G/inx-crypto.git inx-crypto-only:main
```

## Install globally (after clone or from ClockX folder)

```bash
cd inx-crypto
npm install -g .
inx keygen
inx encode -k "YOUR_KEY" "hello"
```

## npm publish (optional)

```bash
npm login
npm publish --access public
```
