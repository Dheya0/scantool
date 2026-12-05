// static/js/results.js
document.addEventListener("DOMContentLoaded", () => {
    const chartCanvas = document.getElementById('severityChart');
    if (!chartCanvas) return;

    // [SECURITY] Safely parse data from data-* attributes instead of injecting into JS
    let chartData;
    let chartLabels;
    try {
        chartData = JSON.parse(chartCanvas.dataset.chartData || '{}');
        chartLabels = JSON.parse(chartCanvas.dataset.chartLabels || '[]');
    } catch (e) {
        console.error("Failed to parse chart data:", e);
        chartCanvas.parentElement.style.display = 'none'; // Hide chart on error
        return;
    }

    const totalVulns = Object.values(chartData).reduce((a, b) => a + b, 0);

    // Hide chart if no vulnerabilities
    if (totalVulns === 0) {
        chartCanvas.parentElement.style.display = 'none';
        return;
    }

    // Determine current theme
    const theme = document.documentElement.getAttribute('data-bs-theme') || 'light';
    const textColor = theme === 'dark' ? '#dcddde' : '#495057';
    const cardBgColor = theme === 'dark' ? 'rgba(47, 49, 54, 0.85)' : '#fff';

    // Register plugin for data labels
    Chart.register(ChartDataLabels);

    // Define chart colors
    const colors = {
        critical: '#dc3545',
        high: '#fd7e14',
        medium: '#0dcaf0',
        low: '#0d6efd',
        info: '#6c757d'
    };

    new Chart(chartCanvas, {
        type: 'doughnut',
        data: {
            labels: chartLabels,
            datasets: [{
                data: [
                    chartData.critical || 0,
                    chartData.high || 0,
                    chartData.medium || 0,
                    chartData.low || 0,
                    chartData.info || 0
                ],
                backgroundColor: [
                    colors.critical,
                    colors.high,
                    colors.medium,
                    colors.low,
                    colors.info
                ],
                borderColor: cardBgColor,
                borderWidth: 4,
                hoverOffset: 12
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: { animateScale: true, animateRotate: true },
            cutout: '65%',
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: textColor, font: { family: "'Poppins', sans-serif" }, padding: 15 }
                },
                tooltip: {
                    enabled: true,
                    backgroundColor: 'rgba(0,0,0,0.7)',
                    titleFont: { family: "'Poppins', sans-serif" },
                    bodyFont: { family: "'Poppins', sans-serif" }
                },
                datalabels: {
                    color: '#fff',
                    textStrokeColor: 'rgba(0,0,0,0.5)',
                    textStrokeWidth: 2,
                    font: { weight: 'bold', family: "'Poppins', sans-serif", size: 13 },
                    formatter: (value) => {
                        if (!value) return '';
                        const percent = totalVulns ? ((value / totalVulns) * 100).toFixed(0) : '0';
                        return `${value}\n(${percent}%)`;
                    }
                }
            }
        }
    });
});