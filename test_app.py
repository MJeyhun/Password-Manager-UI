import unittest
from app import app, init_db, get_db
import os
import tempfile

class PasswordManagerTestCase(unittest.TestCase):
    def setUp(self):
        """Create a temporary database and test client"""
        self.db_fd, self.temp_db = tempfile.mkstemp()
        app.config['TESTING'] = True
        app.config['WTF_CSRF_ENABLED'] = False  # Disable CSRF for testing
        app.config['DB_NAME'] = self.temp_db
        self.app = app.test_client()

        # Initialize database
        init_db()

    def tearDown(self):
        """Close and remove temporary database"""
        os.close(self.db_fd)
        os.unlink(self.temp_db)

    def register_user(self, username, password):
        return self.app.post('/register', data=dict(
            username=username,
            password=password,
            confirm_password=password
        ), follow_redirects=True)

    def login_user(self, username, password):
        return self.app.post('/login', data=dict(
            username=username,
            password=password
        ), follow_redirects=True)

    def test_registration_and_login(self):
        """Test registering and logging in a user"""
        rv = self.register_user('testuser', 'TestPass123!')
        self.assertIn(b'Registration successful', rv.data)

        rv = self.login_user('testuser', 'TestPass123!')
        self.assertIn(b'Welcome back', rv.data)

    def test_vault_access_requires_login(self):
        """Vault should redirect to login if not authenticated"""
        rv = self.app.get('/vault', follow_redirects=True)
        self.assertIn(b'Please log in', rv.data)

    def test_add_and_view_credential(self):
        """Test adding a credential and viewing it"""
        self.register_user('user1', 'SecurePass123!')
        self.login_user('user1', 'SecurePass123!')

        # Add credential
        rv = self.app.post('/add', data=dict(
            service='TestService',
            username='serviceuser',
            password='ServicePass123!'
        ), follow_redirects=True)
        self.assertIn(b'Credential added successfully', rv.data)

        # Access vault
        rv = self.app.get('/vault')
        self.assertIn(b'TestService', rv.data)
        self.assertIn(b'serviceuser', rv.data)

if __name__ == '__main__':
    unittest.main()
