# GAMAV P12/PFX Packager — தமிழ் வழிகாட்டி

இது GitHub Pages-ல் வெளியிடக்கூடிய browser-based PKCS#12 கருவி. `.p12` / `.pfx` கோப்பை உருவாக்க, உள்ளே உள்ள Certificates-ஐப் பார்க்க, PEM கோப்புகளாகப் பிரித்தெடுக்க உதவும்.

## Package செய்வது

1. `Private key` பகுதியில் உங்கள் RSA `.key` / `.pem` கோப்பைத் தேர்வு செய்யவும்.
2. அந்த Key encrypted ஆக இருந்தால் அதன் password-ஐ `Private key password` பகுதியில் மட்டும் உள்ளிடவும்.
3. அதற்குப் பொருந்தும் Signer / End-Entity `.crt` / `.pem` Certificate-ஐத் தேர்வு செய்யவும்.
4. `Chain certificates` பகுதியில் Intermediate Certificate-களைச் சேர்க்கவும். பல கோப்புகளை ஒரே நேரத்தில் தேர்வு செய்யலாம். ஒவ்வொரு கோப்பிலும் பல PEM Certificate blocks இருந்தாலும் வாசிக்கப்படும்.
5. Root CA-ஐ P12-க்குள் சேர்க்க வேண்டிய அவசியம் பொதுவாக இல்லை. வழக்கமாக Root தனியாக Trust Anchor ஆக அமைக்கப்படும். குறிப்பிட்ட receiving software கேட்டால் மட்டுமே `Include Root CA` தேர்வு செய்யவும்.
6. Friendly name விருப்பமானது.
7. வலுவான P12 password அமைத்து மீண்டும் உறுதிப்படுத்தவும்.
8. `Modern (AES-256)` பரிந்துரைக்கப்படுகிறது. பழைய மென்பொருள் தேவைப்பட்டால் மட்டுமே `Compatibility (Triple-DES)` பயன்படுத்தவும்.
9. முதலில் `Check inputs` அழுத்தவும். Private Key மற்றும் Signer Certificate உண்மையாகப் பொருந்துகிறதா என cryptographic check செய்யப்படும்.
10. சரிபார்த்த பிறகு `Create P12 / PFX` அழுத்தி கோப்பைப் பதிவிறக்கவும்.

## Extract / Inspect செய்வது

1. `Extract / Inspect` tab திறக்கவும்.
2. `.p12` அல்லது `.pfx` கோப்பைத் தேர்வு செய்யவும்.
3. அதன் password-ஐ உள்ளிடவும்.
4. `Inspect file` அழுத்தவும்.
5. உள்ளே உள்ள Certificate-களின் Subject, Issuer, Serial, Validity, CA flag, Key Usage, SHA-256 Fingerprint ஆகியவற்றைப் பார்க்கலாம்.
6. தேவையான Certificate-ஐ தனித்தனியாக PEM ஆகவோ, முழு Certificate collection-ஐ PEM bundle ஆகவோ பதிவிறக்கலாம்.
7. Private Key export தனி பொத்தானில் எச்சரிக்கைக்குப் பிறகே நடக்கும். தேவையில்லாமல் Export செய்ய வேண்டாம்.

## GAMAV 3-Certificate Chain உதாரணம்

- Root CA: `GAMAV TEST ROOT CA` — தனியாக பாதுகாப்பாக வைத்துக் கொள்ளவும்; verifier-ல் Trust Anchor ஆக அமைக்கவும்.
- Intermediate CA: `GAMAV TEST INTERMEDIATE CA` — Chain Certificate ஆக P12-ல் சேர்க்கவும்.
- Signer: `GAMAV TEST PDF SIGNER` — அதற்குரிய Private Key + Signer Certificate P12-ல் சேர்க்கவும்.

**P12-ல் Certificate இருப்பதால் மட்டும் Root நம்பகமானதாக மாறாது.** PDF Reader / OS Trust Store-ல் Root CA-ஐ தனியாக நம்பகமாக அமைக்க வேண்டும்.

## பாதுகாப்பு

- இந்த App code-ல் Upload API, Backend, Analytics, localStorage இல்லை. தனிப்பட்ட Key/Password-ஐ App server-க்கு அனுப்புவதில்லை.
- node-forge 1.3.1 என்ற Public JavaScript Library jsDelivr-லிருந்து load ஆகிறது. அந்த CDN-க்கு library கோரிக்கை மட்டும் செல்கிறது; Key/Certificate data அனுப்பப்படாது.
- GitHub-க்கு `.key`, `.p12`, `.pfx`, password அல்லது தனிப்பட்ட Certificate material-ஐ upload செய்யக்கூடாது.
- முதலில் Test Key-களைக் கொண்டு மட்டும் சோதிக்கவும்.
- P12/PFX-ல் பயன்படுத்தக்கூடிய Private Key இருக்கலாம். File மற்றும் password இரண்டையும் தனித்தனியாகப் பாதுகாக்கவும்.

## GitHub Pages வெளியிடுவது

1. GitHub-ல் புதிய Repository உருவாக்கவும்.
2. ZIP-ஐ Extract செய்து அதன் files-ஐ Repository root-ல் upload செய்யவும்.
3. `Settings → Pages` திறக்கவும்.
4. `Deploy from a branch` தேர்வு செய்யவும்.
5. Branch `main`, Folder `/ (root)` தேர்வு செய்து Save செய்யவும்.
6. Pages URL உருவானதும் திறந்து சோதிக்கவும்.

## வரம்புகள்

இது P12/PFX Packager / Inspector மட்டுமே. PDF Signing App அல்ல; Official Indian DSC வழங்காது; USB DSC Token-ஐ இயக்காது; OCSP/CRL அல்லது முழுமையான RFC 5280 validation செய்யாது. இந்த version RSA PEM keys-க்காக அமைக்கப்பட்டுள்ளது; EC keys ஆதரவு இல்லை. ஒவ்வொரு PDF App / OS-லும் உருவாக்கிய P12-ஐத் தனியாகச் சோதிக்க வேண்டும்.
