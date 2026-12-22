# DataLeak Sentinel: SOC & Insider Threat Detection Platform 
### Security Operations, Data Loss Prevention & User Behaviour Analytics

DataLeak Sentinel is a security monitoring and investigation platform built around a practical Blue Team workflow. It brings security events, incident records, investigation activity and evidence into one place, so analysts can review suspicious activity and supervisors can coordinate the response.

The project grew from a simple goal: make security investigations easier to follow. Rather than treating every event as an isolated alert, the application gives a security team a place to review incidents, record findings, track assignments and understand how an investigation has progressed.

---

## Live application — try the public demo

**Open the application:** https://dataleak-sentinel-demo.vercel.app

Use the following account to explore the Public Demo:

| Login field | Public demo value |
|---|---|
| Username | `demo.analyst` |
| Password | `demouseranalyst` |
| Role | Analyst |

These credentials are intentionally public and are provided for demonstration. They are not credentials for the Private Cloud environment.

> **Please note:** The public demo is a showcase environment. It is separate from the private cloud database and is not intended for real-world security operations or sensitive data.

---

## What the platform does

DataLeak Sentinel supports the main stages of a security investigation:

- Review security events and incident records from a centralized interface.
- Examine incident severity, status and risk information.
- Track investigations and their progress.
- Associate evidence records with incidents.
- Record investigation notes and preserve incident history.
- Assign incidents to analysts through supervisor workflows.
- Separate Analyst and Supervisor capabilities using role-based access control.
- View security and network telemetry sections supported by the configured environment.

### Analyst role

Analysts can review security information, work on investigations, examine available evidence and document their findings.

### Supervisor role

Supervisors have additional management capabilities, including user management, incident assignment and oversight of investigation progress.

---

## Screenshots

The screenshots below are captured from the running application.

### Login and environment selection

**Public Demo login**

![Public Demo login](screenshots/01-public-demo-login.webp)

**Private environment selection**

![Private environment login](screenshots/02-private-environment-login.webp)

The Private Cloud environment is separate from the public demo. Private account credentials are not published in this repository.

### Supervisor experience

**Supervisor dashboard**

![Supervisor dashboard](screenshots/03-supervisor-dashboard.webp)

**Incident management**

![Supervisor incident management](screenshots/04-supervisor-incident-management.webp)

**Investigation workspace**

![Supervisor investigations](screenshots/05-supervisor-investigations.webp)

**Audit logs**

![Supervisor audit logs](screenshots/06-supervisor-audit-logs.webp)

### Analyst experience

**Analyst dashboard**

![Analyst dashboard](screenshots/07-analyst-dashboard.webp)

**Dashboard details**

![Analyst dashboard details](screenshots/08-analyst-dashboard-details.webp)

**Incident management**

![Analyst incident management](screenshots/09-analyst-incident-management.webp)

---

## Technology

| Layer | Technologies |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Java 21, Spring Boot |
| Persistence | PostgreSQL, Spring Data JPA, Hibernate |
| Authentication | JWT |
| Password hashing | BCrypt |
| Build | Maven |
| Security integration | Splunk REST API |
| Frontend hosting | Vercel |
| Backend hosting | Render |
| Cloud database | Neon PostgreSQL |
| Source control | Git and GitHub |

---

## Architecture

The frontend, API and database are deployed separately. This keeps the user interface independent from the backend process and allows the hosted application to remain available without relying on a developer's laptop.

```text
Browser
   |
   v
Frontend (Vercel)
   |
   v
Spring Boot REST API (Render)
   |
   +----------------------+
   |                      |
   v                      v
PostgreSQL (Neon)     Splunk REST API
                      (where configured)
```

There are two separate environments:

- **Public Demo:** a dedicated demo backend and database, with the public Analyst account shown above.
- **Private Cloud:** a separate backend and database for the private showcase, with Analyst and Supervisor roles.

The private cloud showcase contains imported historical telemetry and investigation records. It does not depend on a Splunk instance running on the developer's host machine. Live Splunk integration is available in the local environment; the private cloud view uses the stored historical records.

---

## Data and investigation workflow

The database stores information across the application's main functional areas:

- Application users and roles
- Security events
- Security incidents
- Incident evidence
- Incident status history
- Incident assignments
- Investigation notes

The application is designed to keep investigation context together. For example, a security incident can have related evidence, assignment information, status changes and analyst notes, rather than leaving those details scattered across separate places.

---

## Run locally

### Requirements

- Java 21
- PostgreSQL
- Git
- A modern web browser

### 1. Clone the repository

```bash
git clone https://github.com/laxminagakondaganta/DataLeak-Sentinel.git
cd DataLeak-Sentinel
```

### 2. Configure the database

Create a PostgreSQL database and configure the backend environment variables. For example:

```text
DB_URL=jdbc:postgresql://localhost:5432/dataleak_sentinel
DB_USERNAME=your_database_username
DB_PASSWORD=your_database_password
```

Use the port and credentials configured on your own PostgreSQL installation.

### 3. Configure application secrets

Set the required JWT secret and initial account credentials through environment variables before starting the backend. Do not commit database passwords, JWT secrets, access tokens or private account credentials to source control.

The local Splunk integration also requires its configured Splunk connection and truststore environment variables. Keep those values outside the repository.

### 4. Start the backend

On Windows PowerShell:

```powershell
cd backend
.\mvnw.cmd spring-boot:run
```

### 5. Open the frontend

Serve the `frontend` directory with a local development server and open the application in your browser. Select the backend environment that matches your local configuration.

---

## Security notes

- Passwords are stored as BCrypt hashes.
- JWT authentication protects API access.
- Role-based authorization separates Analyst and Supervisor permissions.
- Database credentials and signing secrets are supplied through environment variables.
- Public Demo and Private Cloud use separate databases and accounts.
- Private account credentials are deliberately not included in this README.
- The public demo is for evaluation and demonstration, not production use.

---

## Project status and next steps

The current implementation includes the core dashboard, incident management, investigation views, evidence area, role-based access and audit-history functionality. The project can be extended with additional detection logic, richer behavioural analytics, alerting and integrations with more security data sources.

---

## Repository and demo

- **GitHub:** https://github.com/laxminagakondaganta/DataLeak-Sentinel
- **Live Public Demo:** https://dataleak-sentinel-demo.vercel.app

---

## About

I built DataLeak Sentinel as a hands-on Blue Team project to put security monitoring and incident investigation concepts into practice. Working on it gave me experience connecting a Java backend to a relational database, implementing authentication and role-based workflows, integrating security tooling, and deploying a multi-part application to the cloud.

Thanks for taking the time to explore the project.
