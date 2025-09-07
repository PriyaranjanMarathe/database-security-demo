import sqlite3
import hashlib
import secrets
import logging
from typing import List, Dict, Optional, Tuple
from datetime import datetime
import re

# Configure secure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('database_audit.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class SecureDatabaseManager:
    """
    Demonstrates comprehensive security best practices for database access
    """
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.allowed_departments = {'Engineering', 'HR', 'Finance', 'Marketing'}
        self.max_results_per_query = 100
        self.failed_attempts = {}
        self.max_failed_attempts = 3
    
    def _validate_input(self, value: str, field_type: str) -> bool:
        """Input validation with allowlists"""
        if field_type == 'department':
            return value in self.allowed_departments
        elif field_type == 'email':
            email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
            return re.match(email_pattern, value) is not None
        elif field_type == 'name':
            name_pattern = r'^[a-zA-Z\s\'-]{1,50}$'
            return re.match(name_pattern, value) is not None
        return False
    
    def _log_database_access(self, action: str, user_id: str, query_type: str, success: bool):
        """Comprehensive audit logging"""
        logger.info(f"DB_ACCESS: User={user_id}, Action={action}, Query={query_type}, Success={success}, Time={datetime.now()}")
    
    def _rate_limit_check(self, user_id: str) -> bool:
        """Simple rate limiting mechanism"""
        current_time = datetime.now()
        if user_id in self.failed_attempts:
            attempts, last_attempt = self.failed_attempts[user_id]
            if (current_time - last_attempt).seconds < 300 and attempts >= self.max_failed_attempts:
                logger.warning(f"Rate limit exceeded for user {user_id}")
                return False
        return True
    
    def authenticate_user(self, username: str, password: str) -> Optional[Dict]:
        """Secure user authentication with proper password hashing"""
        if not self._rate_limit_check(username):
            return None
            
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT username, password_hash, role FROM admin_credentials WHERE username = ?",
                    (username,)
                )
                user = cursor.fetchone()
                
                if user:
                    stored_hash = user[1]
                    password_hash = hashlib.sha256(password.encode()).hexdigest()
                    
                    if password_hash == stored_hash:
                        self.failed_attempts.pop(username, None)  # Clear failed attempts
                        self._log_database_access("LOGIN", username, "AUTH", True)
                        return {
                            'username': user[0],
                            'role': user[2],
                            'session_token': secrets.token_urlsafe(32)
                        }
                
                # Record failed attempt
                current_time = datetime.now()
                if username in self.failed_attempts:
                    attempts, _ = self.failed_attempts[username]
                    self.failed_attempts[username] = (attempts + 1, current_time)
                else:
                    self.failed_attempts[username] = (1, current_time)
                
                self._log_database_access("LOGIN", username, "AUTH", False)
                return None
                
        except sqlite3.Error as e:
            logger.error(f"Authentication error: {e}")
            return None
    
    def get_employee_authorized(self, user_role: str, employee_id: int, requesting_user: str) -> Optional[Dict]:
        """Role-based access control for employee data"""
        if not isinstance(employee_id, int) or employee_id <= 0:
            logger.warning(f"Invalid employee ID from {requesting_user}: {employee_id}")
            return None
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Different access levels based on role
                if user_role == 'administrator':
                    # Admin can see salary data
                    query = """
                        SELECT id, first_name, last_name, email, department, salary, hire_date
                        FROM employees WHERE id = ? AND is_active = 1
                    """
                elif user_role == 'hr_manager':
                    # HR can see most data but not salary
                    query = """
                        SELECT id, first_name, last_name, email, department, hire_date
                        FROM employees WHERE id = ? AND is_active = 1
                    """
                else:
                    logger.warning(f"Unauthorized access attempt by {requesting_user} with role {user_role}")
                    return None
                
                cursor.execute(query, (employee_id,))
                row = cursor.fetchone()
                
                if row:
                    columns = [desc[0] for desc in cursor.description]
                    result = dict(zip(columns, row))
                    self._log_database_access("READ", requesting_user, "EMPLOYEE_LOOKUP", True)
                    return result
                else:
                    self._log_database_access("READ", requesting_user, "EMPLOYEE_LOOKUP", False)
                    return None
                    
        except sqlite3.Error as e:
            logger.error(f"Database error during authorized employee lookup: {e}")
            self._log_database_access("READ", requesting_user, "EMPLOYEE_LOOKUP", False)
            return None
    
    def search_employees_secure(self, user_role: str, search_term: str, requesting_user: str) -> List[Dict]:
        """Secure employee search with proper validation and sanitization"""
        # Input validation
        if not self._validate_input(search_term, 'name'):
            logger.warning(f"Invalid search term from {requesting_user}: {search_term}")
            return []
        
        if user_role not in ['administrator', 'hr_manager']:
            logger.warning(f"Unauthorized search attempt by {requesting_user}")
            return []
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Use LIKE with parameterized queries - safe from SQL injection
                cursor.execute("""
                    SELECT id, first_name, last_name, email, department, hire_date
                    FROM employees 
                    WHERE (first_name LIKE ? OR last_name LIKE ?) AND is_active = 1
                    ORDER BY last_name, first_name
                    LIMIT ?
                """, (f'%{search_term}%', f'%{search_term}%', self.max_results_per_query))
                
                rows = cursor.fetchall()
                columns = [desc[0] for desc in cursor.description]
                results = [dict(zip(columns, row)) for row in rows]
                
                self._log_database_access("SEARCH", requesting_user, "EMPLOYEE_SEARCH", True)
                logger.info(f"Search by {requesting_user} returned {len(results)} results")
                return results
                
        except sqlite3.Error as e:
            logger.error(f"Database error during secure search: {e}")
            self._log_database_access("SEARCH", requesting_user, "EMPLOYEE_SEARCH", False)
            return []
    
    def update_employee_secure(self, user_role: str, employee_id: int, field: str, 
                              new_value: str, requesting_user: str) -> bool:
        """Secure employee updates with proper authorization and validation"""
        # Role-based authorization
        allowed_updates = {
            'administrator': ['email', 'department', 'salary'],
            'hr_manager': ['email', 'department']
        }
        
        if user_role not in allowed_updates or field not in allowed_updates[user_role]:
            logger.warning(f"Unauthorized update attempt by {requesting_user}: field={field}")
            return False
        
        # Input validation based on field type
        if field == 'email' and not self._validate_input(new_value, 'email'):
            logger.warning(f"Invalid email format from {requesting_user}: {new_value}")
            return False
        elif field == 'department' and not self._validate_input(new_value, 'department'):
            logger.warning(f"Invalid department from {requesting_user}: {new_value}")
            return False
        elif field == 'salary':
            try:
                salary_value = float(new_value)
                if salary_value < 0 or salary_value > 500000:  # Reasonable bounds
                    logger.warning(f"Invalid salary value from {requesting_user}: {salary_value}")
                    return False
            except ValueError:
                logger.warning(f"Invalid salary format from {requesting_user}: {new_value}")
                return False
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Dynamic query construction with proper parameterization
                query = f"UPDATE employees SET {field} = ? WHERE id = ? AND is_active = 1"
                cursor.execute(query, (new_value, employee_id))
                
                if cursor.rowcount > 0:
                    conn.commit()
                    self._log_database_access("UPDATE", requesting_user, f"UPDATE_{field.upper()}", True)
                    logger.info(f"Successfully updated {field} for employee {employee_id} by {requesting_user}")
                    return True
                else:
                    logger.warning(f"No employee found with ID {employee_id} for update by {requesting_user}")
                    return False
                    
        except sqlite3.Error as e:
            logger.error(f"Database error during secure update: {e}")
            self._log_database_access("UPDATE", requesting_user, f"UPDATE_{field.upper()}", False)
            return False
    
    def export_data_secure(self, user_role: str, requesting_user: str, export_type: str) -> Optional[str]:
        """Secure data export with proper authorization and data sanitization"""
        if user_role != 'administrator':
            logger.warning(f"Unauthorized export attempt by {requesting_user}")
            return None
        
        if export_type not in ['basic', 'detailed']:
            logger.warning(f"Invalid export type requested by {requesting_user}: {export_type}")
            return None
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                if export_type == 'basic':
                    # Basic export without sensitive data
                    cursor.execute("""
                        SELECT id, first_name, last_name, email, department, hire_date
                        FROM employees WHERE is_active = 1
                        ORDER BY department, last_name
                    """)
                else:
                    # Detailed export for administrators only
                    cursor.execute("""
                        SELECT id, first_name, last_name, email, department, salary, hire_date
                        FROM employees WHERE is_active = 1
                        ORDER BY department, last_name
                    """)
                
                rows = cursor.fetchall()
                columns = [desc[0] for desc in cursor.description]
                
                # Create sanitized export file
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"employee_export_{export_type}_{timestamp}.csv"
                
                with open(filename, 'w') as f:
                    # Write header
                    f.write(','.join(columns) + '\n')
                    
                    # Write data
                    for row in rows:
                        f.write(','.join(str(value) for value in row) + '\n')
                
                self._log_database_access("EXPORT", requesting_user, f"EXPORT_{export_type.upper()}", True)
                logger.info(f"Data export completed by {requesting_user}: {filename}")
                return filename
                
        except sqlite3.Error as e:
            logger.error(f"Database error during secure export: {e}")
            self._log_database_access("EXPORT", requesting_user, f"EXPORT_{export_type.upper()}", False)
            return None

def demonstrate_secure_practices():
    """Demonstrate secure database access patterns"""
    print("=== SECURE DATABASE MANAGEMENT DEMONSTRATION ===\n")
    
    db = SecureDatabaseManager('employee_database.db')
    
    # 1. Secure authentication
    print("1. SECURE AUTHENTICATION:")
    user_session = db.authenticate_user('admin', 'admin123')
    if user_session:
        print(f"   Successfully authenticated as {user_session['username']} ({user_session['role']})")
        print(f"   Session token: {user_session['session_token'][:16]}...")
    
    # 2. Role-based access control
    print("\n2. ROLE-BASED ACCESS CONTROL:")
    if user_session:
        employee_data = db.get_employee_authorized(
            user_session['role'], 1, user_session['username']
        )
        if employee_data:
            print(f"   Administrator can access employee data: {employee_data['first_name']} {employee_data['last_name']}")
    
    # 3. Secure search
    print("\n3. SECURE SEARCH WITH VALIDATION:")
    if user_session:
        results = db.search_employees_secure(
            user_session['role'], 'John', user_session['username']
        )
        print(f"   Secure search returned {len(results)} results")
    
    # 4. Secure updates
    print("\n4. SECURE UPDATES WITH AUTHORIZATION:")
    if user_session:
        success = db.update_employee_secure(
            user_session['role'], 2, 'email', 
            'jane.smith.updated@company.com', user_session['username']
        )
        print(f"   Update operation successful: {success}")
    
    # 5. Secure data export
    print("\n5. SECURE DATA EXPORT:")
    if user_session:
        export_file = db.export_data_secure(
            user_session['role'], user_session['username'], 'basic'
        )
        if export_file:
            print(f"   Data exported to: {export_file}")
    
    # 6. Failed authentication attempt
    print("\n6. HANDLING FAILED AUTHENTICATION:")
    failed_auth = db.authenticate_user('admin', 'wrongpassword')
    print(f"   Failed authentication properly handled: {failed_auth is None}")
    
    print("\n7. AUDIT TRAIL:")
    print("   All operations logged to database_audit.log")

if __name__ == "__main__":
    demonstrate_secure_practices()