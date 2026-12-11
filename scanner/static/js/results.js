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

    // Resolve chart chrome from the active shared application theme.
    function chartThemeColors() {
        const theme = document.documentElement.getAttribute('data-bs-theme') || 'dark';
        return {
            text: theme === 'dark' ? '#dcddde' : '#495057',
            surface: theme === 'dark' ? '#121e31' : '#ffffff',
            tooltip: theme === 'dark' ? 'rgba(8, 14, 25, .94)' : 'rgba(28, 41, 64, .94)'
        };
    }
    const initialTheme = chartThemeColors();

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

    const severityChart = new Chart(chartCanvas, {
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
                borderColor: initialTheme.surface,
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
                    labels: { color: initialTheme.text, font: { family: "'Poppins', sans-serif" }, padding: 15 }
                },
                tooltip: {
                    enabled: true,
                    backgroundColor: initialTheme.tooltip,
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

    function syncChartTheme() {
        const theme = chartThemeColors();
        severityChart.options.plugins.legend.labels.color = theme.text;
        severityChart.options.plugins.tooltip.backgroundColor = theme.tooltip;
        severityChart.data.datasets[0].borderColor = theme.surface;
        severityChart.update('none');
    }

    document.addEventListener('ethicalscanner:themechange', syncChartTheme);
});