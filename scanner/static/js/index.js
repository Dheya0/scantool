// /static/js/index.js

document.addEventListener('DOMContentLoaded', () => {
    console.log("[System] Scanner UI initialized.");

    const scanForm = document.getElementById('scan-form');
    if (!scanForm) {
        console.error("[Error] Scan form not found on the page.");
        return;
    }

    scanForm.addEventListener('submit', async function(e) {
        console.log("[Submit] Form submit event triggered.");
        // 1. منع الصفحة من إعادة التحميل الكلاسيكي
        e.preventDefault();
        console.log("[Action] Scan button clicked, default prevented.");

        // 2. البحث عن زر الإرسال لتغيير شكله
        const submitBtn = this.querySelector('button[type="submit"]');
        const originalBtnHtml = submitBtn ? submitBtn.innerHTML : 'إطلاق الفحص الشامل';

        if (submitBtn) {
            submitBtn.disabled = true;
            submitBtn.innerHTML = `<span class="spinner-border spinner-border-sm me-2"></span> جاري الإرسال...`;
        }

        try {
            // 3. جمع كل بيانات النموذج (بما فيها الرابط والوحدات و CSRF Token المخفي)
            const formData = new FormData(this);

            // تحقق سريع من الرابط
            const url = formData.get('target_url');
            console.log("[Validation] Target URL:", url);
            if (!url || !url.startsWith('http')) {
                alert("يرجى إدخال رابط يبدأ بـ http:// أو https://");
                throw new Error("Invalid URL");
            }

            console.log("[Network] Sending request to backend: ", this.action);

            // 4. إرسال الطلب للخادم
            const response = await fetch(this.action, {
                method: 'POST',
                body: formData // سيقوم المتصفح تلقائياً بإرسال الـ CSRF لأنه موجود كـ input hidden
            });

            console.log(`[Network] Server responded with status: ${response.status}, redirected: ${response.redirected}, url: ${response.url}`);

            // 5. معالجة الرد
            if (response.redirected) {
                // النجاح! الخادم يطلب منا الانتقال لصفحة التقدم
                console.log("[Success] Redirecting to:", response.url);
                window.location.href = response.url;
            } else {
                // فشل (الخادم أرجع رسالة خطأ بدلاً من التحويل)
                const errorText = await response.text();
                console.error("[Backend Error] Server returned:", errorText);
                alert("رفض الخادم الطلب. افتح الـ Console لمعرفة التفاصيل.");
            }

        } catch (error) {
            console.error("[Client Error] Request failed:", error);
            // لا تظهر Alert هنا إذا كان الخطأ بسبب الرابط (Invalid URL) لأننا أظهرناه بالفعل
            if (error.message !== "Invalid URL") {
                alert("فشل الاتصال بالخادم: " + error.message);
            }
        } finally {
            // 6. إعادة الزر لشكله الطبيعي في حالة الفشل
            if (submitBtn) {
                submitBtn.disabled = false;
                submitBtn.innerHTML = originalBtnHtml;
            }
        }
    });

    // --- معالج زر التحليل بالذكاء الاصطناعي (مفعّل — كان alert "لاحقاً") ---
    const aiBtn = document.getElementById('ai-recon-btn');
    const targetInput = document.getElementById('target_url');
    if (aiBtn && targetInput) {
        aiBtn.addEventListener('click', async () => {
            const url = targetInput.value.trim();
            if (!url || !url.startsWith('http')) {
                alert("أدخل رابط الهدف أولاً (يبدأ بـ http/https).");
                return;
            }

            const panel = document.getElementById('ai-recon-result');
            const spinner = document.getElementById('ai-spinner');
            const content = document.getElementById('ai-content');
            const summaryEl = document.getElementById('ai-summary');
            const tagsEl = document.getElementById('ai-tech-tags');
            const recEl = document.getElementById('ai-recommendations');
            if (!panel || !spinner || !content) return;

            panel.style.display = 'block';
            spinner.style.display = 'block';
            content.style.display = 'none';

            try {
                const csrf = document.querySelector('meta[name="csrf-token"]').content;
                const res = await fetch('/ai-recon', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
                    body: JSON.stringify({ target_url: url })
                });
                const data = await res.json();
                spinner.style.display = 'none';
                content.style.display = 'block';

                if (data.error) {
                    summaryEl.textContent = data.error;
                    tagsEl.innerHTML = '';
                    recEl.textContent = '';
                    return;
                }

                summaryEl.textContent = data.summary_ar || '';
                tagsEl.innerHTML = '';
                (data.potential_tech || []).forEach(t => {
                    const badge = document.createElement('span');
                    badge.className = 'badge bg-secondary me-1';
                    badge.textContent = t;   // textContent لا JS مباشر — حماية من XSS
                    tagsEl.appendChild(badge);
                });
                recEl.textContent = 'وحدات مقترحة: ' + (data.recommended_modules || []).join(', ');
            } catch (e) {
                spinner.style.display = 'none';
                content.style.display = 'block';
                summaryEl.textContent = 'تعذر إتمام التحليل الذكي. تأكد من إعداد GEMINI_API_KEY على الخادم.';
                tagsEl.innerHTML = '';
                recEl.textContent = '';
            }
        });
    }
});