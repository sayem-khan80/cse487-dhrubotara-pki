async function loadDashboard() {
    try {
        const healthResponse = await fetch('/api/health');
        if (!healthResponse.ok) {
            throw new Error('Health API unavailable');
        }

        const health = await healthResponse.json();
        document.getElementById('health').textContent = health.status;

        const clientResponse = await fetch('/api/client');
        if (!clientResponse.ok) {
            throw new Error('Client authentication unavailable');
        }

        const client = await clientResponse.json();
        document.getElementById('client').textContent =
            client.client_identity;

    } catch (error) {
        document.getElementById('health').textContent = 'Unavailable';
        document.getElementById('client').textContent =
            'Authentication required';
    }
}

async function loadReports() {
    const message = document.getElementById('message');
    const body = document.getElementById('reports');

    message.textContent = 'Loading...';
    body.replaceChildren();

    try {
        const response = await fetch('/api/reports');

        if (!response.ok) {
            throw new Error('HTTP ' + response.status);
        }

        const data = await response.json();
        const reports = data.reports || [];

        document.getElementById('count').textContent = reports.length;

        if (!reports.length) {
            message.textContent = 'No reports found.';
            return;
        }

        message.textContent = 'Reports loaded successfully.';

        for (const item of reports) {
            const report = item.report || {};
            const row = document.createElement('tr');

            [
                report.patient_ref,
                report.test_type,
                report.result,
                report.report_date,
                item.submitted_by
            ].forEach(value => {
                const cell = document.createElement('td');
                cell.textContent = value || '-';
                row.appendChild(cell);
            });

            body.appendChild(row);
        }

    } catch (error) {
        message.textContent = 'Could not load reports: ' + error.message;
    }
}

document.getElementById('refreshReports').addEventListener(
    'click',
    loadReports
);

loadDashboard();
loadReports();

// Report submission handler
document.getElementById('reportForm').addEventListener('submit', async function(event) {
    event.preventDefault();

    const message = document.getElementById('submitMessage');
    message.textContent = 'Submitting report...';

    const report = {
        patient_ref: document.getElementById('patient_ref').value.trim(),
        test_type: document.getElementById('test_type').value.trim(),
        result: document.getElementById('result').value.trim(),
        report_date: document.getElementById('report_date').value
    };

    if (Object.values(report).some(value => !value.trim())) {
        message.textContent = 'Error: All fields are required.';
        return;
    }

    if (Object.values(report).some(value => value.length > 200)) {
        message.textContent = 'Error: Each field must be 200 characters or fewer.';
        return;
    }

    if (!/^\d{4}-\d{2}-\d{2}$/.test(report.report_date)) {
        message.textContent = 'Error: Invalid report date format.';
        return;
    }

    try {
        const response = await fetch('/api/reports', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(report)
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || 'Submission failed');
        }

        message.textContent = 'Report submitted successfully!';
        document.getElementById('reportForm').reset();

        await loadReports();

    } catch (error) {
        message.textContent = 'Error: ' + error.message;
    }
});
