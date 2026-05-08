# SQL Server PII Data Scanner

Automated framework to scan SQL Server databases for potential PII data such as credit card numbers.

## Features
- Scans all user tables and columns
- Detects numeric patterns resembling card numbers
- Validates using Luhn Algorithm
- Stores results in centralized table
- Supports large database environments

## Use Case
Helps DBAs identify sensitive data for:
- GDPR compliance
- PCI DSS audits
- Data masking initiatives

## Technologies Used
- T-SQL
- Dynamic SQL
- System Catalog Views

## Author
Jameel Ahmed Qureshi  
SQL Server DBA | 9+ Years Experience
