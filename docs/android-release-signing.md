# Android release signing

The `cli-v*` release pipeline builds `tunlion-android.apk` from the same commit as
the CLI archives, signs it with the release keystore, verifies it with
`apksigner`, and attaches it to the GitHub release with its SHA-256
(`tunlion-android.apk.sha256`, also listed in `SHA256SUMS`).

The workflow reads four repository secrets:

- `ANDROID_KEYSTORE_BASE64`: the PKCS#12/JKS keystore, base64 encoded.
- `ANDROID_KEYSTORE_PASSWORD`: the keystore password.
- `ANDROID_KEY_ALIAS`: the key alias inside the keystore.
- `ANDROID_KEY_PASSWORD`: the key password (the same as the keystore password
  for a PKCS#12 keystore).

## One-time owner setup

Run these in a shell with `gh` authenticated for this repository. Nothing here
creates a key inside the repository. Keep the keystore file and its password
safe: Android requires the same key for every future update.

```sh
# 1. Create the upload keystore once, outside the repository.
read -rsp "Keystore password: " ANDROID_PW; echo
keytool -genkeypair -v -storetype PKCS12 \
  -keystore ~/tunlion-android-release.p12 \
  -alias tunlion -keyalg RSA -keysize 4096 -validity 10000 \
  -storepass "$ANDROID_PW" -keypass "$ANDROID_PW" \
  -dname "CN=Tunlion, O=Tunlion"

# 2. Publish the keystore and credentials to GitHub Actions secrets.
base64 -w0 ~/tunlion-android-release.p12 | gh secret set ANDROID_KEYSTORE_BASE64
printf '%s' "$ANDROID_PW" | gh secret set ANDROID_KEYSTORE_PASSWORD
gh secret set ANDROID_KEY_ALIAS --body tunlion
printf '%s' "$ANDROID_PW" | gh secret set ANDROID_KEY_PASSWORD
unset ANDROID_PW
```

On macOS, where `base64` has no `-w0`, use `base64 -i ~/tunlion-android-release.p12`
instead; the workflow decodes whitespace in the base64 value.

The next `cli-v*` tag run builds and publishes the signed APK. If any secret is
missing, the release fails before uploading an unsigned APK.
