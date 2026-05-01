# SafeVault Project Submission

## Project Overview
This project is a secure vault application demonstrating defensive programming techniques.

## Vulnerabilities Identified & Fixed
- **SQL Injection**: We identified that queries were being built with string concatenation. We fixed this by implementing parameterized queries throughout the application.
- **Insecure Authentication**: Passwords were originally stored in plain text. We implemented SHA-256 hashing and forced Basic Authentication for all sensitive routes.
- **Missing Authorization (RBAC)**: Any user could access delete functions. We implemented a role-based check ensuring only 'admin' accounts can execute the delete endpoint.
- **XSS prevention**: Input validation ensures that only appropriate data types (e.g., integers for IDs) are accepted.

## AI (Copilot/Gemini) Assistance
- **Secure Code Generation**: The AI provided the boilerplate for the Flask middleware and the correctly formatted parameterized SQL queries.
- **Debugging**: The AI identified logic errors in the role check and suggested using `isinstance()` for input validation.
- **Test Case Generation**: The AI helped generate the `unittest` suite to simulate common attack vectors like SQL injection.
