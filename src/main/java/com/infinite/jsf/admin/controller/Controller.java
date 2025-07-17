package com.infinite.jsf.admin.controller;

import java.util.Map;

import javax.faces.application.FacesMessage;
import javax.faces.context.FacesContext;

import org.apache.log4j.Logger;

import com.infinite.jsf.admin.model.User;
import com.infinite.jsf.admin.model.UserStatus;
import com.infinite.jsf.admin.service.AdminService;

public class Controller {

	private static final Logger logger = Logger.getLogger(Controller.class);

	private User user = new User();
	private String otp;
	private String newPassword;
	private String confirmPassword;
	private String usernameOrEmail;
	private AdminService service = new AdminService();
	private boolean otpSent = false;


	public String getConfirmPassword() {
		return confirmPassword;
	}

	public void setConfirmPassword(String confirmPassword) {
		this.confirmPassword = confirmPassword;
	}

	public String getUsernameOrEmail() {
		return usernameOrEmail;
	}

	public void setUsernameOrEmail(String usernameOrEmail) {
		this.usernameOrEmail = usernameOrEmail;
	}

	public String getNewPassword() {
		return newPassword;
	}

	public void setNewPassword(String newPassword) {
		this.newPassword = newPassword;
	}

	public boolean isOtpSent() {
		return otpSent;
	}

	public void setOtpSent(boolean otpSent) {
		this.otpSent = otpSent;
	}

	public User getUser() {
		return user;
	}

	public void setUser(User user) {
		this.user = user;
	}

	public String getOtp() {
		return otp;
	}

	public void setOtp(String otp) {
		this.otp = otp;
	}

	/**
	 * Sends OTP to the user's email during registration.
	 *
	 * @return null to stay on the same page or navigation string on success.
	 */
	public String sendOtpToEmail() {
		Map<String, String> validationErrors = service.validateUserInputFields(user);

		if (!validationErrors.isEmpty()) {
			logger.warn("Validation failed before sending OTP.");
			for (Map.Entry<String, String> entry : validationErrors.entrySet()) {
				FacesContext.getCurrentInstance().addMessage(entry.getKey(),
						new FacesMessage(FacesMessage.SEVERITY_WARN, entry.getValue(), null));
			}
			return null;
		}

		Map<String, String> otpErrors = service.sendEmailOtp(user.getEmail(), user.getUsername());

		if (otpErrors.isEmpty()) {
			logger.info("OTP sent successfully to: " + user.getEmail());
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_INFO, "OTP has been sent to your email.", null));
			otpSent = true;
		} else {
			logger.warn("Failed to send OTP due to: " + otpErrors);
			for (Map.Entry<String, String> entry : otpErrors.entrySet()) {
				FacesContext.getCurrentInstance().addMessage(entry.getKey(),
						new FacesMessage(FacesMessage.SEVERITY_ERROR, entry.getValue(), null));
			}
		}

		return null;
	}


	/**
	 * Verifies the OTP and registers the user.
	 *
	 * @return Navigation string to login page if successful, null otherwise.
	 */
	public String verifyOtpAndSignUp() {
		user.setStatus(UserStatus.INACTIVE); // Default status during registration
		logger.info("Attempting to register user: " + user.getEmail());

		boolean registered = service.registerUser(user, otp);

		if (registered) {
			logger.info("User registered successfully: " + user.getEmail());
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_INFO, "Registration successful. Please login.", null));

			// Reset fields
			otp = null;
			otpSent = false;
			user = new User();
			return "Login.jsp?faces-redirect=true"; 
		} else {
			logger.warn("User registration failed for: " + user.getEmail());
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_ERROR,
							"Registration failed. Please verify inputs and OTP. Email/Username may already exist.", null));
		}

		return null;
	}

	/**
	 * Logs in a user using username/email and password.
	 *
	 * @return Navigation string to dashboard if successful, null otherwise.
	 */
	public String login() {
		logger.info("Login attempt for username/email: " + user.getUsername());

		if (user.getUsername() == null || user.getUsername().trim().isEmpty()
				|| user.getPassword() == null || user.getPassword().trim().isEmpty()) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_WARN, "Please enter username/email and password.", null));
			return null;
		}

		Map<String, String> result = service.login(user.getUsername(), user.getPassword());

		if (result.containsKey("success")) {
			// Retrieve full user for session
			User loggedInUser = user.getUsername().contains("@") 
					? service.findByEmail(user.getUsername()) 
							: service.findByUsername(user.getUsername());

			FacesContext.getCurrentInstance().getExternalContext().getSessionMap().put("loggedInUser", loggedInUser);

			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_INFO, "Login successful. Welcome " + loggedInUser.getFirstName(), null));

			logger.info("Login successful for user: " + loggedInUser.getUsername());
			user = new User();
			otp = null;
			otpSent = false;

			return "AdminDashBoard.jsp?faces-redirect=true";
		}

		// Show specific error messages
		for (Map.Entry<String, String> entry : result.entrySet()) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_ERROR, entry.getValue(), null));
		}

		return null;
	}


	/**
	 * Logs out the currently logged-in user and invalidates the session.
	 *
	 * @return Navigation string to login page if successful, null otherwise.
	 */
	public String logout() {
		// Getting User stored from session 
		User loggedInUser = (User) FacesContext.getCurrentInstance().getExternalContext().getSessionMap().get("loggedInUser");

		if (loggedInUser == null) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_WARN, "No user is logged in.", null));
			return null;
		}
		//Getting User From logged User
		int userId = loggedInUser.getUserId();

		boolean result = service.logout(userId);

		if (result) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_INFO, "Logout successful.", null));

			// Clear user data from controller
			user = new User();
			otp = null;
			otpSent = false;

			// Optionally, invalidate session here:
			FacesContext.getCurrentInstance().getExternalContext().invalidateSession();

			// Redirect to login page after logout
			return "Login.jsp?faces-redirect=true";
		} else {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_ERROR, "Logout failed. Please try again.", null));
			return null;
		}
	}

	/**
	 * Sends OTP for the forgot password process to the user’s email or username.
	 *
	 * @return null to stay on the page.
	 */
	public String sendOtpForForgotPassword() {
		String input = usernameOrEmail != null ? usernameOrEmail.trim() : null;
		logger.info("Request to send OTP for Forgot Password to: " + input);

		if (input == null || input.isEmpty()) {
			FacesContext.getCurrentInstance().addMessage("usernameOrEmail",
					new FacesMessage(FacesMessage.SEVERITY_WARN, "Please enter your email or username.", null));
			return null;
		}

		// Call service to send OTP and get validation or sending errors
		Map<String, String> errors = service.sendForgotPasswordOtp(input);

		if (errors.isEmpty()) {
			logger.info("OTP for Forgot Password sent successfully to: " + input);
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_INFO, "OTP has been sent to your email.", null));
			otpSent = true;
		} else {
			logger.error("Failed to send OTP for Forgot Password due to errors: " + errors);
			for (Map.Entry<String, String> entry : errors.entrySet()) {
				FacesContext.getCurrentInstance().addMessage(entry.getKey(),
						new FacesMessage(FacesMessage.SEVERITY_ERROR, entry.getValue(), null));
			}
		}

		return null;
	}


	/**
	 * Verifies the OTP entered for forgot password.
	 *
	 * @return Navigation string to reset password page if OTP valid, null otherwise.
	 */
	public String verifyOtpForForgotPassword() {
		if (usernameOrEmail == null || usernameOrEmail.trim().isEmpty()) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_WARN, "Please enter your username or email.", null));
			return null;
		}
		if (otp == null || otp.trim().isEmpty()) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_WARN, "Please enter the OTP sent to your email.", null));
			return null;
		}

		// Verify OTP using service layer
		boolean isOtpValid = service.verifyForgotPasswordOtp(usernameOrEmail.trim(), otp.trim());

		if (isOtpValid) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_INFO, "OTP verified. You can now reset your password.", null));
			// Redirect to reset password page
			return "ResetPassword.jsp?faces-redirect=true";
		} else {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_ERROR, "Invalid OTP. Please try again.", null));
			return null;
		}
	}

	/**
	 * Resets the user password after OTP verification.
	 *
	 * @return Navigation string to login page if successful, null otherwise.
	 */
	public String resetPasswordAfterOtp() {
		String input = usernameOrEmail != null ? usernameOrEmail.trim() : null;
		logger.info("Attempting password reset for: " + input);

		// Basic validation
		if (input == null || input.isEmpty()) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_WARN, "Please enter your email or username.", null));
			return null;
		}
		if (otp == null || otp.trim().isEmpty()) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_WARN, "Please enter the OTP sent to your email.", null));
			return null;
		}
		if (newPassword == null || newPassword.trim().isEmpty()) {
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_WARN, "Please enter a new password.", null));
			return null;
		}

		boolean resetSuccess = service.forgotPassword(input, otp.trim(), newPassword.trim());

		if (resetSuccess) {
			logger.info("Password reset successful for user: " + input);
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_INFO, "Password has been reset successfully. Please login.", null));

			// Clear fields
			usernameOrEmail = null;
			otp = null;
			newPassword = null;
			user = new User();
			otpSent = false;

			return "Login.jsp?faces-redirect=true";
		} else {
			logger.warn("Password reset failed for user: " + input);
			FacesContext.getCurrentInstance().addMessage(null,
					new FacesMessage(FacesMessage.SEVERITY_ERROR,
							"Password reset failed. Verify OTP and ensure new password is not same as last 3 passwords.", null));
		}
		return null;
	}
}