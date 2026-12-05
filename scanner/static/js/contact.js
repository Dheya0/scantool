 // Use an IIFE to encapsulate logic and avoid polluting the global scope
        (() => {
            'use strict';

            const messageTextarea = document.getElementById('message-textarea');
            const charCounter = document.getElementById('char-counter');

            // Proceed only if both elements exist on the page
            if (!messageTextarea || !charCounter) {
                return;
            }

            // A safe way to get maxLength, defaults to 500 if not found in validator
            const maxLength = parseInt('{{ form.message.validators[-1].max or 500 }}', 10);

            const updateCounter = () => {
                const currentLength = messageTextarea.value.length;
                charCounter.textContent = `${currentLength} / ${maxLength}`;

                // Use a single point of truth for classes
                let statusClass = 'text-muted';
                if (currentLength > maxLength) {
                    statusClass = 'text-danger fw-bold';
                } else if (currentLength > maxLength * 0.9) {
                    statusClass = 'text-warning';
                }

                charCounter.className = `form-text ${statusClass}`;
            };

            // Add the event listener and run the counter once on page load
            messageTextarea.addEventListener('input', updateCounter);
            updateCounter();

        })();
