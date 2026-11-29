# Translating

caswhois ships the same complete interface languages in the server and CLI. Locale files are embedded from `src/common/i18n/locales/`; the English file defines the keys and source wording.

| Code | Language | Native name | Direction |
|------|----------|-------------|-----------|
| `ar` | Arabic | العربية | RTL |
| `de` | German | Deutsch | LTR |
| `en` | English | English | LTR |
| `es` | Spanish | Español | LTR |
| `fr` | French | Français | LTR |
| `it` | Italian | Italiano | LTR |
| `ja` | Japanese | 日本語 | LTR |
| `zh` | Chinese | 中文 | LTR |

## File format and translation rules

- Locale files are UTF-8 JSON, formatted with two-space indentation and no comments or trailing commas. Keep the structure, key names, and key order aligned with `en.json`; translate values only.
- Preserve every named placeholder, including its spelling and braces. Translators may move placeholders to fit the language's grammar.
- Keep every CLDR plural category required by the language. The registry and validator define the supported categories; a missing category or locale key fails validation.
- Translate complete phrases in a consistent, neutral register. Do not join sentence fragments or translate product names, protocol names, code, file names, configuration keys, URLs, or literal values users must enter.
- Use the glossary below for recurring interface terms. Keep language-specific punctuation, quotation marks, number formatting, and RTL behavior natural to the language.
- Translate every user-facing string, including errors, accessibility labels, setup prompts, and CLI help. Do not put user-facing text directly in templates or add a locale that is incomplete.

## Contribution workflow

1. For an existing language, edit only its locale file unless the change also introduces or updates English source strings. When English keys change, update all eight locale files in the same change.
2. For a new language, copy the structure of `en.json`, translate every key, fill its `meta` fields, register its native name, direction, and CLDR plural categories in `src/common/i18n/i18n.go`, add the code to `server.i18n.available_languages` in the generated `web.yml`, and update the README language list and this table. The build-time validator must see exactly the same language set in the registry and locale files.
3. Check the JSON syntax, placeholders, plural categories, key parity, and metadata. Keep optional `meta.translators` entries to contributors who have chosen to be credited.
4. Review the server and CLI in that language at 320, 768, and 1280 pixel widths. Check for clipping and awkward wrapping; check the mirrored layout for Arabic. Long unspaced text must wrap, and a new script that the system font stack may not cover needs an appropriate font-stack entry.
5. Run `make test` to execute the locale validator and project checks inside the Docker toolchain. Do not run Go tools directly on the host.
6. Submit the locale change through the normal pull request process. Reviewers check language completeness, placeholders, plural categories, glossary consistency, layout, and the documented locale count. Native-speaker review is welcome but is not required to merge.

## Glossary

These terms follow the wording already used by the preferences and help translations. Reuse them consistently; adapt grammar and inflection as needed.

| English | Arabic | German | Spanish | French | Italian | Japanese | Chinese |
|---------|--------|--------|---------|--------|--------|----------|---------|
| token | رمز | Token | token | jeton | token | トークン | 令牌 |
| paste | الصق | einfügen | pegar | coller | incollare | 貼り付ける | 粘贴 |
| rotate | تدوير | Erneuern | Rotar | Renouveler | Ruotare | ローテーション | 轮换 |
| revoke | إبطال | Widerrufen | Revocar | Révoquer | Revocare | 無効化 | 撤销 |

## Credits

No translator names or handles are currently recorded in the locale metadata. Contributors may add their preferred name or handle to the locale's optional `meta.translators` field; the maintainer updates this page when a contributor requests public credit.
