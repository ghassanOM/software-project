#!/bin/bash
# تشغيل محفظة الوثائق بنقرة مزدوجة على Mac (أو: bash start.command على Linux)
cd "$(dirname "$0")" || exit 1

if ! command -v python3 >/dev/null 2>&1; then
  echo "لم يتم العثور على Python 3. قم بتثبيته من https://www.python.org/downloads/ ثم أعد المحاولة."
  read -r -p "اضغط Enter للإغلاق..."
  exit 1
fi

echo "جاري تشغيل محفظة الوثائق في وضع الاختبار..."
echo "لإيقاف الخادم: اضغط Ctrl+C أو أغلق هذه النافذة."
echo

# فتح المتصفح بعد ثانيتين حتى يكون الخادم جاهزاً
(sleep 2; (open "http://localhost:8083" || xdg-open "http://localhost:8083") >/dev/null 2>&1) &

python3 server.py --dev
read -r -p "توقف الخادم. اضغط Enter للإغلاق..."
