// WebScanPro Report JavaScript

// Chart.js instance
let severityChart = null;

/**
 * Initialize severity chart
 */
function initChart(chartData) {
    const ctx = document.getElementById('severityChart');
    if (!ctx) return;

    const colors = ['#dc3545', '#fd7e14', '#ffc107', '#17a2b8'];
    
    severityChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: chartData.labels,
            datasets: [{
                label: 'Issues by Severity',
                data: chartData.data,
                backgroundColor: colors,
                borderColor: colors,
                borderWidth: 0,
                borderRadius: 4,
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            return context.parsed.x + ' issue(s)';
                        }
                    }
                }
            },
            scales: {
                x: {
                    beginAtZero: true,
                    ticks: {
                        stepSize: 1
                    },
                    grid: {
                        color: 'rgba(0, 0, 0, 0.05)'
                    }
                },
                y: {
                    grid: {
                        display: false
                    }
                }
            }
        }
    });
}

/**
 * Toggle issue card expanded/collapsed state
 */
function toggleIssue(headerElement) {
    const card = headerElement.closest('.issue-card');
    const details = card.querySelector('.issue-details');
    
    if (details.style.display === 'none' || details.style.display === '') {
        details.style.display = 'block';
        card.classList.add('open');
    } else {
        details.style.display = 'none';
        card.classList.remove('open');
    }
}

/**
 * Toggle full response visibility
 */
function toggleFullResponse(button) {
    const card = button.closest('.issue-card');
    const fullResponse = card.querySelector('.full-response');
    const truncated = card.querySelector('.code-block.truncated');
    
    if (fullResponse.style.display === 'none') {
        fullResponse.style.display = 'block';
        truncated.style.display = 'none';
        button.textContent = 'View Truncated Response';
    } else {
        fullResponse.style.display = 'none';
        truncated.style.display = 'block';
        button.textContent = 'View Full Response';
    }
}

/**
 * Copy content to clipboard and show toast
 */
function copyToClipboard(button, elementId) {
    const element = document.getElementById(elementId);
    const text = element.textContent;
    
    // Use modern Clipboard API
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => {
            showToast('Copied to clipboard!');
            updateButtonFeedback(button);
        }).catch(err => {
            fallbackCopy(text);
        });
    } else {
        // Fallback for older browsers
        fallbackCopy(text);
    }
}

/**
 * Fallback copy method for older browsers
 */
function fallbackCopy(text) {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    
    try {
        document.execCommand('copy');
        showToast('Copied to clipboard!');
    } catch (err) {
        showToast('Failed to copy', 'error');
    }
    
    document.body.removeChild(textarea);
}

/**
 * Update button feedback
 */
function updateButtonFeedback(button) {
    const originalText = button.textContent;
    button.textContent = '✓ Copied';
    button.style.opacity = '0.7';
    
    setTimeout(() => {
        button.textContent = originalText;
        button.style.opacity = '1';
    }, 2000);
}

/**
 * Show toast notification
 */
function showToast(message, type = 'success') {
    const toast = document.getElementById('toast');
    
    if (!toast) {
        console.warn('Toast element not found');
        return;
    }
    
    toast.textContent = message;
    toast.classList.add('show');
    
    if (type === 'error') {
        toast.style.background = '#dc3545';
    } else {
        toast.style.background = '#28a745';
    }
    
    setTimeout(() => {
        toast.classList.remove('show');
    }, 3000);
}

/**
 * Highlight code blocks using highlight.js
 */
function highlightCode() {
    if (typeof hljs !== 'undefined') {
        document.querySelectorAll('code[class^="language-"]').forEach((block) => {
            hljs.highlightElement(block);
        });
    }
}

/**
 * Filter issues by search term
 */
function filterIssues() {
    const searchBox = document.getElementById('searchBox');
    const searchTerm = searchBox ? searchBox.value.toLowerCase() : '';
    const issueCards = document.querySelectorAll('.issue-card');
    let visibleCount = 0;

    issueCards.forEach(card => {
        const title = card.querySelector('.issue-title').textContent.toLowerCase();
        const description = card.querySelector('.issue-details p') ? 
            card.querySelector('.issue-details p').textContent.toLowerCase() : '';
        const host = card.querySelector('.info-item') ? 
            card.querySelector('.info-item').textContent.toLowerCase() : '';

        const matches = !searchTerm || 
                       title.includes(searchTerm) || 
                       description.includes(searchTerm) ||
                       host.includes(searchTerm);

        if (matches) {
            card.style.display = '';
            visibleCount++;
        } else {
            card.style.display = 'none';
        }
    });

    // Show message if no results
    let noResults = document.getElementById('noResults');
    if (visibleCount === 0 && searchTerm) {
        if (!noResults) {
            noResults = document.createElement('div');
            noResults.id = 'noResults';
            noResults.className = 'alert alert-warning mt-4';
            noResults.textContent = 'No issues match your search.';
            document.querySelector('.issues-container').parentElement.appendChild(noResults);
        }
        noResults.style.display = 'block';
    } else if (noResults) {
        noResults.style.display = 'none';
    }
}

/**
 * Scroll to top of page
 */
function scrollToTop() {
    window.scrollTo({
        top: 0,
        behavior: 'smooth'
    });
}

/**
 * Download JSON data
 */
function downloadJSON() {
    const jsonElement = document.getElementById('jsonData');
    if (!jsonElement) {
        showToast('JSON data not available', 'error');
        return;
    }

    const jsonText = jsonElement.textContent;
    const blob = new Blob([jsonText], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security_report_${new Date().getTime()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    
    showToast('JSON downloaded successfully!');
}

/**
 * Smooth scroll for TOC links
 */
document.addEventListener('DOMContentLoaded', function() {
    const tocLinks = document.querySelectorAll('.toc-link');
    
    tocLinks.forEach(link => {
        link.addEventListener('click', function(e) {
            e.preventDefault();
            const targetId = this.getAttribute('href').substring(1);
            const targetElement = document.getElementById(targetId);
            
            if (targetElement) {
                // Expand the issue if collapsed
                const issueCard = targetElement.closest('.issue-card');
                const details = issueCard.querySelector('.issue-details');
                if (details && (details.style.display === 'none' || details.style.display === '')) {
                    details.style.display = 'block';
                    issueCard.classList.add('open');
                }
                
                // Smooth scroll
                targetElement.scrollIntoView({
                    behavior: 'smooth',
                    block: 'start'
                });
            }
        });
    });

    // Show scroll-to-top button on scroll
    const scrollToTopBtn = document.getElementById('scrollToTop');
    if (scrollToTopBtn) {
        window.addEventListener('scroll', function() {
            if (window.pageYOffset > 300) {
                scrollToTopBtn.style.display = 'block';
            } else {
                scrollToTopBtn.style.display = 'none';
            }
        });
    }

    // Initialize search
    const searchBox = document.getElementById('searchBox');
    if (searchBox) {
        searchBox.addEventListener('keyup', filterIssues);
    }
});

/**
 * Enhanced print function
 */
function printReport() {
    // Expand all issues before printing
    const issueCards = document.querySelectorAll('.issue-card');
    issueCards.forEach(card => {
        const details = card.querySelector('.issue-details');
        if (details) {
            details.style.display = 'block';
        }
    });

    // Trigger print dialog
    window.print();

    // Optionally collapse issues after print dialog closes
    // Note: This timing is approximate and browser-dependent
    setTimeout(() => {
        issueCards.forEach(card => {
            const details = card.querySelector('.issue-details');
            if (details && !card.classList.contains('print-open')) {
                details.style.display = 'none';
            }
        });
    }, 500);
}

/**
 * PDF Export fallback using html2pdf library (optional)
 * Uncomment script tag in template to enable
 */
function exportToPDF() {
    const element = document.querySelector('.main-content');
    const opt = {
        margin: 10,
        filename: `security_report_${new Date().getTime()}.pdf`,
        image: { type: 'jpeg', quality: 0.98 },
        html2canvas: { scale: 2 },
        jsPDF: { orientation: 'portrait', unit: 'mm', format: 'a4' }
    };

    if (typeof html2pdf !== 'undefined') {
        html2pdf().set(opt).from(element).save();
    } else {
        showToast('PDF library not loaded. Please use Print to PDF instead.', 'error');
    }
}

/**
 * Expand all issues
 */
function expandAllIssues() {
    document.querySelectorAll('.issue-card').forEach(card => {
        const details = card.querySelector('.issue-details');
        if (details) {
            details.style.display = 'block';
            card.classList.add('open');
        }
    });
}

/**
 * Collapse all issues
 */
function collapseAllIssues() {
    document.querySelectorAll('.issue-card').forEach(card => {
        const details = card.querySelector('.issue-details');
        if (details) {
            details.style.display = 'none';
            card.classList.remove('open');
        }
    });
}

// Utility: Create anchors for deep linking
function createDeepLinks() {
    document.querySelectorAll('.issue-card').forEach((card, index) => {
        card.id = `issue-${index + 1}`;
    });
}

// Initialize on document ready
document.addEventListener('DOMContentLoaded', createDeepLinks);
