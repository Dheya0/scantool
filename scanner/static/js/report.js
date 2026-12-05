// static/js/report.js
document.addEventListener("DOMContentLoaded", function() {
    const ctx = document.getElementById('severityChart');
    if (!ctx) return;

    const chartData = {
        critical: {{ chart_data.critical|default(0) }},
        high: {{ chart_data.high|default(0) }},
        medium: {{ chart_data.medium|default(0) }},
        low: {{ chart_data.low|default(0) }}
    };

    const total = Object.values(chartData).reduce((a, b) => a + b, 0);
    if (total === 0) {
        ctx.parentElement.style.display = 'none';
        return;
    }

    const colors = [
        getComputedStyle(document.documentElement).getPropertyValue('--sev-critical').trim(),
        getComputedStyle(document.documentElement).getPropertyValue('--sev-high').trim(),
        getComputedStyle(document.documentElement).getPropertyValue('--sev-medium').trim(),
        getComputedStyle(document.documentElement).getPropertyValue('--sev-low').trim()
    ];

    new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['{{tr.critical_findings}}', '{{tr.high_findings}}', '{{tr.medium_findings}}', '{{tr.low_findings}}'],
            datasets: [{
                data: Object.values(chartData),
                backgroundColor: colors,
                borderColor: '#ffffff',
                borderWidth: 3,
                hoverOffset: 10
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '65%',
            plugins: {
                legend: {
                    display: true,
                    position: 'bottom',
                    labels: { color: '#344054', font: { family: "'Inter', sans-serif" }, padding: 10 }
                },
                tooltip: { enabled: true }
            }
        }
    });
});
