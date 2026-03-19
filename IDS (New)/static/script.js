document.addEventListener("DOMContentLoaded", function () {

    function fetchAlerts() {
        fetch("/get_alerts")
            .then(response => response.json())
            .then(data => {
                const tableBody = document.querySelector("#alertTable tbody");
                tableBody.innerHTML = "";

                data.alerts.forEach(alert => {
                    const row = document.createElement("tr");

                    row.innerHTML = `
                        <td>${alert.id}</td>
                        <td>${alert.time}</td>
                        <td>${alert.source_ip}</td>
                        <td>${alert.attack_type}</td>
                        <td>${alert.status}</td>
                    `;

                    tableBody.appendChild(row);
                });
            })
            .catch(error => console.error("Error fetching alerts:", error));
    }

    fetchAlerts();

    setInterval(fetchAlerts, 3000);


    const searchInput = document.getElementById('searchInput');

    searchInput.addEventListener('keyup', function() {
        const filter = searchInput.value.toLowerCase();
        const rows = document.querySelectorAll("#alertTable tbody tr");

        rows.forEach(row => {
            const ipCell = row.getElementsByTagName('td')[2];
            const ipText = ipCell.textContent.toLowerCase();
            row.style.display = ipText.includes(filter) ? "" : "none";
        });
    });


    const ctx = document.getElementById('attackChart');
    if (ctx) {
        new Chart(ctx, {
            type: 'bar',
            data: {
                labels: ['DoS', 'Brute Force', 'Port Scan'],
                datasets: [{
                    label: 'Number of Attacks',
                    data: [45, 30, 50],
                    backgroundColor: ['#2563eb', '#f59e0b', '#ef4444']
                }]
            },
            options: { responsive: true }
        });
    }

});