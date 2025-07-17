package com.infinite.jsf.admin.service;

import java.sql.Timestamp;
import java.util.Calendar;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import org.apache.log4j.Logger;

import com.infinite.jsf.admin.daoImpl.AdminDaoImpl;
import com.infinite.jsf.admin.model.Otp;
import com.infinite.jsf.admin.model.OtpStatus;
import com.infinite.jsf.admin.model.Reason;
import com.infinite.jsf.admin.model.User;
import com.infinite.jsf.admin.model.UserStatus;
import com.infinite.jsf.util.EncryptPassword;
import com.infinite.jsf.util.MailSend;

public class AdminService {

	private static final Logger logger = Logger.getLogger(AdminService.class);

	private AdminDaoImpl dao = new AdminDaoImpl();


	/**
	 * Sends OTP for user registration (sign-up) after checking for duplicate email or username.
	 *
	 * @param email The user's email address.
	 * @param username The desired username.
	 * @return A map containing validation or process errors, empty if successful.
	 */
	public Map<String, String> sendEmailOtp(String email, String username) {
		Map<String, String> errors = new HashMap<>();

		logger.info("Checking if user/email already exists before sending OTP.");

		// Check if user or email already exists
		if (dao.existsByEmail(email)) {
			errors.put("email", "This email is already registered.");
		}
		if (dao.existsByUsername(username)) {
			errors.put("username", "This username is already taken.");
		}
		if (!errors.isEmpty()) {
			return errors; // return errors if any found
		}

		logger.info("Generating and sending OTP to: " + email);
		String otpCode = String.format("%06d", new Random().nextInt(999999));

		Timestamp now = new Timestamp(System.currentTimeMillis());
		Calendar cal = Calendar.getInstance();
		cal.add(Calendar.MINUTE, 5);
		Timestamp expiry = new Timestamp(cal.getTimeInMillis());

		Otp otp = new Otp();
		otp.setEmail(email);
		otp.setOtpCode(otpCode);
		otp.setCreatedAt(now);
		otp.setExpiresAt(expiry);
		otp.setReason(Reason.SIGNUP);
		otp.setStatus(OtpStatus.ACTIVE);

		String message = "Your OTP for email verification is: " + otpCode;

		try {
			MailSend.sendInfo(email, "Email Verification OTP", message);
		} catch (Exception e) {
			logger.error("Failed to send email: ", e);
			errors.put("email", "Failed to send OTP email. Please try again.");
			return errors;
		}

		boolean saved = dao.saveEmailOtp(otp);
		if (!saved) {
			errors.put("email", "Internal error saving OTP. Please try again.");
		}

		return errors;
	}

	/**
	 * Validates the fields of the User object for sign-up.
	 *
	 * @param user The User object containing input data.
	 * @return A map of field-specific validation errors.
	 */
	public Map<String, String> validateUserInputFields(User user) {
		Map<String, String> errors = new HashMap<>();

		if (user == null) {
			errors.put("general", "User input is missing.");
			return errors;
		}

		if (user.getFirstName() == null || user.getFirstName().trim().isEmpty())
			errors.put("firstName", "First name is required.");
		else if (!user.getFirstName().matches("^[A-Za-z]{2,}$"))
			errors.put("firstName", "First name must contain at least 2 letters and no numbers or special characters.");

		if (user.getLastName() == null || user.getLastName().trim().isEmpty())
			errors.put("lastName", "Last name is required.");
		else if (!user.getLastName().matches("^[A-Za-z]{2,}$"))
			errors.put("lastName", "Last name must contain at least 2 letters and no numbers or special characters.");

		if (user.getUsername() == null || user.getUsername().trim().isEmpty())
			errors.put("username", "Username is required.");
		else if (!user.getUsername().matches("^[A-Za-z][A-Za-z0-9_]{3,19}$"))
			errors.put("username", "Username must be 4-20 characters long and start with a letter and contain only letters, numbers, or underscores.");

		if (user.getEmail() == null || user.getEmail().trim().isEmpty()) 
			errors.put("email", "Email is required.");
		else if (!user.getEmail().matches("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")) 
			errors.put("email", "Invalid email format.");

		if (user.getPassword() == null || user.getPassword().trim().isEmpty()) 
			errors.put("password", "Password is required.");
		else if (!user.getPassword().matches("^(?=.*[A-Za-z])(?=.*\\d)(?=.*[@$!%*?&])[A-Za-z\\d@$!%*?&]{12,}$")) 
			errors.put("password", "Password must be at least 12 characters and include letters, numbers, and at least one special character (e.g., @, $, %, etc.).");


		return errors;
	}


	/**
	 * Sends OTP for forgot password workflow after verifying the existence of the user/email.
	 *
	 * @param emailOrUsername The email or username of the user.
	 * @return A map containing any errors encountered during the process.
	 */
	public Map<String, String> sendForgotPasswordOtp(String emailOrUsername) {
		Map<String, String> errors = new HashMap<>();

		boolean isEmail = emailOrUsername.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$");

		if (isEmail) {
			if (!dao.existsByEmail(emailOrUsername)) {
				errors.put("usernameOrEmail", "Email not found.");
				return errors;
			}
		} else {
			if (!dao.existsByUsername(emailOrUsername)) {
				errors.put("usernameOrEmail", "Username not found.");
				return errors;
			}
		}

		String email = isEmail ? emailOrUsername
				: (dao.findByUsername(emailOrUsername) != null ? dao.findByUsername(emailOrUsername).getEmail() : null);

		if (email == null || email.isEmpty()) {
			errors.put("usernameOrEmail", "Failed to resolve email for the username.");
			return errors;
		}

		// Generate OTP
		String otpCode = String.format("%06d", new Random().nextInt(999999));
		Timestamp now = new Timestamp(System.currentTimeMillis());
		Calendar cal = Calendar.getInstance();
		cal.add(Calendar.MINUTE, 5);
		Timestamp expiry = new Timestamp(cal.getTimeInMillis());

		Otp otp = new Otp();
		otp.setEmail(email);
		otp.setOtpCode(otpCode);
		otp.setCreatedAt(now);
		otp.setExpiresAt(expiry);
		otp.setReason(Reason.FORGOT_PASSWORD);
		otp.setStatus(OtpStatus.ACTIVE);

		String message = "Your OTP for password reset is: " + otpCode;

		try {
			MailSend.sendInfo(email, "Forgot Password OTP", message);
		} catch (Exception e) {
			logger.error("Failed to send email: ", e);
			errors.put("usernameOrEmail", "Failed to send OTP email.");
			return errors;
		}

		if (!dao.saveEmailOtp(otp)) {
			errors.put("usernameOrEmail", "Failed to save OTP.");
		}

		return errors; // return empty if success
	}


	/**
	 * Registers the user using the provided OTP and user details.
	 *
	 * @param user The User object with user details.
	 * @param otp The OTP entered by the user.
	 * @return true if registration is successful, false otherwise.
	 */
	public boolean registerUser(User user, String otp) {
		logger.info("Registering user: " + (user != null ? user.getEmail() : "null"));

		if (user == null || otp == null || otp.trim().isEmpty()) return false;

		// Validations
		if (user.getFirstName() == null || user.getFirstName().trim().isEmpty() || !user.getFirstName().matches("^[A-Za-z]+$")) return false;
		if (user.getLastName() == null || user.getLastName().trim().isEmpty() || !user.getLastName().matches("^[A-Za-z]+$")) return false;
		if (user.getUsername() == null || user.getUsername().trim().isEmpty() || !user.getUsername().matches("^[A-Za-z][A-Za-z0-9_]{3,19}$")) return false;
		if (user.getEmail() == null || !user.getEmail().matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$")) return false;
		if (!otp.matches("^\\d{6}$")) return false;

		String encryptedPassword = EncryptPassword.getCode(user.getPassword());
		user.setPassword(encryptedPassword);

		return dao.signUp(user, otp);
	}

	/**
	 * Handles login for a user using username/email and password.
	 *
	 * @param usernameOrEmail The username or email entered by the user.
	 * @param plainPassword The plaintext password entered by the user.
	 * @return A map with success message or error messages depending on the outcome.
	 */
	public Map<String, String> login(String usernameOrEmail, String plainPassword) {
		Map<String, String> result = new HashMap<>();

		if (usernameOrEmail == null || plainPassword == null) {
			result.put("error", "Username/email and password are required.");
			return result;
		}

		boolean isEmail = usernameOrEmail.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$");
		User user = isEmail ? dao.findByEmail(usernameOrEmail) : dao.findByUsername(usernameOrEmail);

		if (user == null) {
			result.put(isEmail ? "email" : "username", (isEmail ? "Email" : "Username") + " does not exist.");
			return result;
		}

		if (user.getStatus() == UserStatus.ACTIVE) {
			result.put("status", "User already logged in.");
			return result;
		}

		String encryptedPassword = EncryptPassword.getCode(plainPassword);
		if (!encryptedPassword.equals(user.getPassword())) {
			result.put("password", "Incorrect password.");
			return result;
		}

		// Update status to ACTIVE
		if (dao.setUserStatusActive(user.getUserId())) {
			result.put("success", "Login successful");
			result.put("userId", String.valueOf(user.getUserId()));
		} else {
			result.put("error", "Internal error activating user.");
		}

		return result;
	}

	/**
	 * Finds and returns a user based on their username.
	 *
	 * @param username The username to search.
	 * @return The corresponding User object, or null if not found.
	 */
	public User findByUsername(String username) {
		return dao.findByUsername(username);
	}

	/**
	 * Finds and returns a user based on their email.
	 *
	 * @param email The email to search.
	 * @return The corresponding User object, or null if not found.
	 */
	public User findByEmail(String email) {
		return dao.findByEmail(email);
	}

	/**
	 * Logs out the user by setting their status to INACTIVE.
	 *
	 * @param userId The ID of the user to log out.
	 * @return true if logout is successful, false otherwise.
	 */
	public boolean logout(int userId) {
		return dao.logout(userId);
	}

	/**
	 * Handles forgot password by validating the OTP and updating the password.
	 *
	 * @param usernameOrEmail The username or email of the user.
	 * @param otpInput The OTP entered by the user.
	 * @param newPassword The new password (plain text) to be hashed and stored.
	 * @return true if password reset is successful, false otherwise.
	 */
	public boolean forgotPassword(String usernameOrEmail, String otpInput, String newPassword) {
		if (usernameOrEmail == null || otpInput == null || newPassword == null) return false;
		String newPasswordHash = EncryptPassword.getCode(newPassword);
		return dao.forgotPassword(usernameOrEmail.trim(), otpInput.trim(), newPasswordHash);
	}

	/**
	 * Retrieves the email associated with the given username.
	 *
	 * @param username The username whose email needs to be fetched.
	 * @return The email of the user, or null if not found.
	 */
	public String getEmailByUsername(String username) {
		if (username == null || username.trim().isEmpty()) return null;
		User user = dao.findByUsername(username.trim());
		return user != null ? user.getEmail() : null;
	}


	/**
	 * Fetches the user's password history up to the specified limit.
	 *
	 * @param userId The ID of the user.
	 * @param limit The number of recent passwords to fetch.
	 * @return List of password hashes.
	 */
	public List<String> getPasswordHistory(int userId, int limit) {
		return dao.getPasswordHistory(userId, limit);
	}

	/**
	 * Verifies the OTP entered by the user for the forgot password process.
	 *
	 * @param usernameOrEmail The username or email of the user.
	 * @param otpCode The 6-digit OTP to verify.
	 * @return true if OTP is valid and active, false otherwise.
	 */
	public boolean verifyForgotPasswordOtp(String usernameOrEmail, String otpCode) {
		logger.info("Verifying OTP for forgot password for: " + usernameOrEmail);

		if (usernameOrEmail == null || otpCode == null || !otpCode.matches("^\\d{6}$")) {
			logger.warn("Invalid input for OTP verification.");
			return false;
		}

		// Resolve email from username if needed
		String email = usernameOrEmail.matches("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+$")
				? usernameOrEmail
						: getEmailByUsername(usernameOrEmail);

		if (email == null) {
			logger.warn("Email not found for: " + usernameOrEmail);
			return false;
		}

		Timestamp now = new Timestamp(System.currentTimeMillis());

		try {
			List<Otp> activeOtps = dao.getActiveOtpByEmail(email, otpCode, Reason.FORGOT_PASSWORD, now);
			if (activeOtps != null && !activeOtps.isEmpty()) {
				logger.info("Valid OTP found.");
				return true;
			} else {
				logger.warn("OTP invalid or expired.");
				return false;
			}
		} catch (Exception e) {
			logger.error("Error verifying OTP: ", e);
			return false;
		}
	}
}