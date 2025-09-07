import sqlite3
import hashlib
import os

def create_employee_database():
    """Create an employee database with sample data"""
    conn = sqlite3.connect('employee_database.db')
    cursor = conn.cursor()
    
    # Create employees table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS employees (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        first_name TEXT NOT NULL,
        last_name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        department TEXT NOT NULL,
        salary REAL NOT NULL,
        ssn TEXT NOT NULL,
        hire_date TEXT NOT NULL,
        is_active BOOLEAN DEFAULT 1
    )
    ''')
    
    # Create a sensitive table for admin access
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS admin_credentials (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        last_login TEXT
    )
    ''')
    
    # Sample employee data
    employees = [
        ('John', 'Doe', 'john.doe@company.com', 'Engineering', 85000.00, '123-45-6789', '2023-01-15'),
        ('Jane', 'Smith', 'jane.smith@company.com', 'HR', 65000.00, '987-65-4321', '2022-03-20'),
        ('Bob', 'Johnson', 'bob.johnson@company.com', 'Finance', 75000.00, '456-78-9123', '2023-06-10'),
        ('Alice', 'Williams', 'alice.williams@company.com', 'Engineering', 90000.00, '789-12-3456', '2021-11-05'),
        ('Charlie', 'Brown', 'charlie.brown@company.com', 'Marketing', 60000.00, '321-54-9876', '2023-02-28'),
        ('Diana', 'Davis', 'diana.davis@company.com', 'Engineering', 95000.00, '654-32-1098', '2020-09-15'),
    ]
    
    cursor.executemany('''
    INSERT OR IGNORE INTO employees (first_name, last_name, email, department, salary, ssn, hire_date)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', employees)
    
    # Sample admin credentials (never do this in production!)
    admin_password = hashlib.sha256('admin123'.encode()).hexdigest()
    hr_password = hashlib.sha256('hr456'.encode()).hexdigest()
    
    admin_users = [
        ('admin', admin_password, 'administrator', '2024-01-01'),
        ('hr_manager', hr_password, 'hr_manager', '2024-01-02'),
    ]
    
    cursor.executemany('''
    INSERT OR IGNORE INTO admin_credentials (username, password_hash, role, last_login)
    VALUES (?, ?, ?, ?)
    ''', admin_users)
    
    conn.commit()
    conn.close()
    print("Database created successfully with sample data!")

if __name__ == "__main__":
    create_employee_database()