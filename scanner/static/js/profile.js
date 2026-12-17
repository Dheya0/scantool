// static/js/profile.js — AEGIS account settings page behavior.
// Scroll-spy for the settings navigation + focus handling for the delete modal.

document.addEventListener('DOMContentLoaded', () => {
    const navLinks = document.querySelectorAll('#settings-nav a');
    const sections = document.querySelectorAll('.container .card[id]');

    // Highlight the nav entry of the section crossing the viewport middle.
    const sectionObserver = new IntersectionObserver(
        (entries) => {
            entries.forEach((entry) => {
                if (!entry.isIntersecting) return;
                const sectionId = entry.target.getAttribute('id');
                navLinks.forEach((link) => {
                    link.classList.toggle('active', link.getAttribute('href') === `#${sectionId}`);
                });
            });
        },
        { root: null, rootMargin: '-40% 0px -40% 0px', threshold: 0 }
    );
    sections.forEach((section) => sectionObserver.observe(section));

    // Smooth scroll when clicking a settings nav entry.
    navLinks.forEach((link) => {
        link.addEventListener('click', (event) => {
            event.preventDefault();
            const targetId = link.getAttribute('href');
            const target = document.querySelector(targetId);
            if (target) {
                window.scrollTo({ top: target.offsetTop - 100, behavior: 'smooth' });
            }
        });
    });

    // Focus the password field when the delete-account modal opens.
    const deleteModal = document.getElementById('deleteAccountModal');
    if (deleteModal) {
        deleteModal.addEventListener('shown.bs.modal', () => {
            const passwordInput = deleteModal.querySelector('input[name="password"]');
            if (passwordInput) passwordInput.focus();
        });
    }
});
