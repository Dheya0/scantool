// /static/js/app.js

(() => {
    'use strict';

    /**
     * يقوم بتهيئة جميع عناصر التوست (Toast) في الصفحة لتظهر تلقائيًا.
     */
    const initializeToasts = () => {
        // [تحسين] استخدام try-catch فردي لضمان استمرار عمل بقية التوستات
        // في حالة فشل واحد منها.
        document.querySelectorAll('.toast').forEach(toastEl => {
            try {
                const toast = new bootstrap.Toast(toastEl, {
                    autohide: true,
                    delay: 5000 // يختفي بعد 5 ثوانٍ
                });
                toast.show();
            } catch (error) {
                console.error("Failed to initialize a toast element:", error, toastEl);
            }
        });
    };

    /**
     * يقوم بإدارة وظيفة تبديل السمات (فاتح/داكن) وحفظ اختيار المستخدم.
     */
    const initializeThemeSwitcher = () => {
        const themeToggler = document.getElementById('theme-toggler');
        if (!themeToggler) {
            return; // توقف إذا لم يكن زر التبديل موجودًا في الصفحة
        }

        const htmlEl = document.documentElement;

        /**
         * يطبق سمة معينة ويحفظها في localStorage.
         * @param {string} theme - السمة المراد تطبيقها ('light' or 'dark').
         */
        const applyTheme = (theme) => {
            htmlEl.setAttribute('data-bs-theme', theme);
            localStorage.setItem('theme', theme);
            const icon = themeToggler.querySelector('i');
            if (icon) {
                // تبديل الأيقونة بناءً على السمة
                icon.className = theme === 'dark' ? 'bi bi-sun-fill' : 'bi bi-moon-stars-fill';
            }
        };

        /**
         * يقرأ السمة الحالية ويقوم بتبديلها إلى السمة الأخرى.
         */
        const toggleTheme = () => {
            const currentTheme = htmlEl.getAttribute('data-bs-theme');
            const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
            applyTheme(newTheme);
        };

        // --- التهيئة الأولية ---
        // عند تحميل الصفحة، قم بتطبيق السمة المحفوظة أو السمة الافتراضية (داكن)
        const savedTheme = localStorage.getItem('theme');
        // [تحسين] التحقق من صحة القيمة المحفوظة
        applyTheme((savedTheme === 'light' || savedTheme === 'dark') ? savedTheme : 'dark');

        // إضافة معالج الحدث للزر
        themeToggler.addEventListener('click', toggleTheme);
    };

    /**
     * [ميزة جديدة] إضافة وظيفة لإعادة تهيئة العناصر الديناميكية.
     * مفيدة لواجهات htmx أو أي محتوى يتم تحميله بعد تحميل الصفحة الأولي.
     */
    const reinitializeDynamicComponents = () => {
        initializeToasts();
        // أضف هنا أي وظائف تهيئة أخرى تحتاجها (مثل Tooltips)
    };

    // --- نقطة الدخول الرئيسية ---
    // انتظر حتى يتم تحميل محتوى الصفحة بالكامل قبل تشغيل السكريبتات
    if (document.readyState === "loading") {
        document.addEventListener('DOMContentLoaded', () => {
            initializeToasts();
            initializeThemeSwitcher();
        });
    } else {
        // إذا تم تحميل الصفحة بالفعل، قم بالتشغيل فورًا
        initializeToasts();
        initializeThemeSwitcher();
    }

    // [ميزة جديدة] جعل وظيفة إعادة التهيئة متاحة عالميًا إذا لزم الأمر
    window.App = window.App || {};
    window.App.reinitialize = reinitializeDynamicComponents;

})();