# טריוויה שנות ה-80

אפליקציית אנדרואיד (WebView) עם מאגר שאלות על הסדרה "שנות ה-80".

- את קובץ ה-APK האחרון מורידים מדף ה-Releases של המאגר.
- כל דחיפה לענף `main` בונה APK חדש דרך GitHub Actions.
- `app/src/main/assets/index.html` – המשחק עצמו.
- `tools/` – הסקריפט שמייצר את מאגר השאלות ותבנית העמוד.

## חתימה
ה-APK שנבנה כאן ב-GitHub Actions חתום במפתח debug זמני. את הגרסה להתקנה חותמים מחוץ למאגר עם המפתח הקבוע (שלא נשמר כאן), בעזרת `signing-tools/sign_apk.py`, ובודקים עם `signing-tools/verify_apk.py`.
