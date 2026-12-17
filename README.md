# Tarmoq darslari: Android va iOS ilovasi

Muallif: Kuchimov Muhammadi Uktam o'g'li

Ilova ikki qismdan iborat:

- **Internetsiz:** simulyator, 9 brend uchun sozlash buyruqlari, subnet kalkulyatori va mashqi, birinchi uchta dars.
- **Internet bilan:** kurslar, kabinet, testlar va pullik darslar. Ular saytingizdan ochiladi, ruxsat serverda tekshiriladi. Pullik dars matni ilova fayliga kirmaydi.

## APK yig'ish (kompyuterga hech narsa o'rnatmasdan)

1. GitHub'da yopiq (private) repo oching va shu papkani yuklang.
2. **Actions > Ilovani yig'ish > Run workflow**. Sayt manzilini yozing (`https://` bilan). Sayt hali bo'lmasa, bo'sh qoldiring: oflayn qism ishlaydi.
3. Ish tugagach, pastdagi **android** faylini yuklab oling. Ichida APK bor, uni telefonga o'tkazib o'rnatasiz.

## Doimiy imzo

Kalitsiz yig'ilgan `-sinov.apk` faqat sinash uchun: u ochiq sinov kaliti bilan imzolanadi va alohida ilova bo'lib o'rnatiladi. O'quvchilarga tarqatmang. Tarqatishdan oldin kalit yarating (Java kerak):

    keytool -genkeypair -v -keystore kalit.jks -alias tarmoq -keyalg RSA -keysize 4096 -validity 10000

GitHub repo > Settings > Secrets and variables > Actions bo'limiga uchta qiymat qo'shing:

| Nomi | Qiymati |
|---|---|
| KALIT_BASE64 | `kalit.jks` faylining base64 ko'rinishi (PowerShell: `[Convert]::ToBase64String([IO.File]::ReadAllBytes("kalit.jks"))`) |
| KALIT_PAROLI | kalit paroli |
| KALIT_NOMI | tarmoq |

**Kalit va parolni yo'qotmang, hech kimga bermang.** Yo'qolsa, o'rnatilgan ilovani yangilab bo'lmaydi.

## Google Play

"Google Play yoki App Store uchunmi" belgisini yoqing, `.aab` faylini yuklang. Bu nusxada narx, sotib olish va kodlar ko'rinmaydi, chunki do'konlar raqamli darsni o'z to'lov tizimidan tashqarida sotishga ruxsat bermaydi.

## iPhone va iPad

Run workflow oynasida iOS belgisini yoqsangiz, `.ipa` ham yig'iladi. U imzosiz, shu holicha iPhone'ga o'rnatilmaydi. App Store yoki TestFlight uchun Apple Developer hisobi (yillik to'lov) va Xcode'li Mac kerak: `npm ci`, `node tayyorla.mjs`, `npx cap sync ios`, so'ng `ios/App/App.xcodeproj` ni ochib, Signing bo'limida jamoangizni tanlaysiz.

Apple boshqa joyda sotib olingan darslarni ko'rsatadigan ilovadan shu darslarni ilova ichida (In-App Purchase) ham sotishni talab qilishi mumkin. Bu to'lov hali qo'shilmagan.

Ungacha iPhone foydalanuvchilari saytni Safari'da ochib, "Ulashish > Bosh ekranga" orqali o'rnatadi.

## Bilib qo'ying

- `sozlama.json` dagi `id` (uz.tarmoqdarslari.app) do'konga chiqqandan keyin o'zgarmaydi.
- Android ilovasida skrinshot va ekran yozuvi o'chirilgan. iPhone'da buni to'liq to'sib bo'lmaydi.
- Oflayn qismni yangilash: platforma papkasida `node ilova-yasash.mjs ../ilova/www-asos`.
