package com.infinite.jsf.admin.daoImpl;

import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import javax.naming.NamingException;

import org.hibernate.Criteria;
import org.hibernate.Session;
import org.hibernate.Transaction;
import org.hibernate.criterion.Restrictions;
import org.hibernate.criterion.Order;
import org.apache.log4j.Logger;

import com.infinite.ejb.admin.RemoteHelper;
import com.infinite.ejb.admin.UserBeanRemote;
import com.infinite.jsf.admin.dao.AdminDao;
import com.infinite.jsf.admin.model.Otp;
import com.infinite.jsf.admin.model.OtpStatus;
import com.infinite.jsf.admin.model.PasswordHistory;
import com.infinite.jsf.admin.model.Reason;
import com.infinite.jsf.admin.model.User;
import com.infinite.jsf.admin.model.UserStatus;
import com.infinite.jsf.util.EncryptPassword;
import com.infinite.jsf.util.SessionHelper;

public class AdminDaoImpl implements AdminDao {


	static UserBeanRemote remote;
	static {
		try {
			remote = RemoteHelper.lookUpRemoteStatelessUserNew();
		} catch (NamingException e) {
			// TODO Auto-generated catch block
			e.printStackTrace();
		}
	}
	private static final Logger logger = Logger.getLogger(AdminDaoImpl.class);

	@Override
	/**
	 * Handles user signup process with OTP validation.
	 * 
	 * @param userInput The user details for signup.
	 * @param otpInput The OTP entered by the user.
	 * @return true if signup is successful, false otherwise.
	 */
	public boolean signUp(User userInput, String otpInput) {
		Transaction transaction = null;
		Session session = null;

		try {
			session = SessionHelper.getConnection().openSession();
			logger.debug("Session opened for signUp.");

			logger.info("Validating OTP for email: " + userInput.getEmail());

			List<Otp> validOtps = getActiveOtpByEmail(userInput.getEmail(), otpInput, Reason.SIGNUP, new Timestamp(System.currentTimeMillis()));

			if (validOtps.isEmpty()) {
				logger.warn("Invalid or expired OTP for email: " + userInput.getEmail());
				return false;
			}

			logger.debug("Saving user to database.");

			com.infinite.ejb.admin.User a= new com.infinite.ejb.admin.User();
			a.setUserId(userInput.getUserId());
			a.setCreatedAt(userInput.getCreatedAt());
			a.setFirstName(userInput.getFirstName());
			a.setLastName(userInput.getLastName());
			a.setUsername(userInput.getUsername());
			a.setEmail(userInput.getEmail());
			a.setPassword(userInput.getPassword());
			a.setStatus(com.infinite.ejb.admin.UserStatus.valueOf(userInput.getStatus().name()));
			a.setUpdatedAt(userInput.getUpdatedAt());
			String rt = remote.SignUp(a);
			System.out.println(rt);
			logger.info("User saved: " + userInput.getUsername());

			Otp usedOtp = (Otp) validOtps.get(0);
			Otp managedOtp = (Otp) session.get(Otp.class, usedOtp.getOtpId());

			if (managedOtp != null) {
				transaction = session.beginTransaction();
				managedOtp.setStatus(OtpStatus.EXPIRED);
				managedOtp.setExpiresAt(new Timestamp(System.currentTimeMillis()));
				session.update(managedOtp);
				transaction.commit();  

				logger.debug("OTP marked as expired for OTP ID: " + managedOtp.getOtpId());
			}


			return true;

		} catch (Exception e) {
			if (transaction != null) transaction.rollback();
			logger.error("Exception during signUp: ", e);
			e.printStackTrace();  // <--- print full stack trace to console
			return false;
		} finally {
			if (session != null) {
				session.close();
				logger.debug("Session closed for signUp.");
			}
		}
	}


	@Override
	/**
	 * Persists a new OTP entry into the database.
	 *
	 * @param otp The OTP object to save.
	 * @return true if saved successfully, false otherwise.
	 */
	public boolean saveEmailOtp(Otp otp) {
		Transaction tx = null;
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			logger.debug("Session opened for saveEmailOtp.");

			tx = session.beginTransaction();
			session.save(otp);
			tx.commit();
			logger.info("OTP saved for email: " + otp.getEmail());
			return true;

		} catch (Exception e) {
			if (tx != null) tx.rollback();
			logger.error("Exception during saveEmailOtp: ", e);
			return false;
		} finally {
			if (session != null) {
				session.close();
				logger.debug("Session closed for saveEmailOtp.");
			}
		}
	}


	@Override
	/**
	 * Performs login for a user using username or email and password.
	 *
	 * @param usernameOrEmail The username or email of the user.
	 * @param password The password provided by the user.
	 * @return The authenticated User object if login is successful, null otherwise.
	 */
	public User login(String usernameOrEmail, String password) {
		Transaction tx = null;
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			tx = session.beginTransaction();

			Criteria criteria = session.createCriteria(User.class)
					.add(Restrictions.or(
							Restrictions.eq("username", usernameOrEmail),
							Restrictions.eq("email", usernameOrEmail)))
					.add(Restrictions.eq("password", password));

			User user = (User) criteria.uniqueResult();

			if (user == null) {
				logger.warn("Invalid login credentials for: " + usernameOrEmail);
				return null;
			}

			if (user.getStatus() != UserStatus.ACTIVE) {
				logger.warn("Login attempt while already ACTIVE: " + user.getUsername());
				return null;
			}

			tx.commit();

			logger.info("Login successful for user: " + user.getUsername());
			return user;

		} 
		catch (Exception e) {
			if (tx != null) tx.rollback();
			logger.error("Exception during login", e);
			return null;
		}
		finally {
			if (session != null) {
				session.close();
				logger.debug("Session closed after login.");
			}
		}
	}


	@Override
	/**
	 * Logs out the user by setting their status to INACTIVE.
	 *
	 * @param userId The ID of the user to log out.
	 * @return true if logout is successful, false otherwise.
	 */
	public boolean logout(int userId) {
		Transaction tx = null;
		Session session = null;

		try {
			session = SessionHelper.getConnection().openSession();
			tx = session.beginTransaction();

			User user = (User) session.get(User.class, userId);
			if (user != null && user.getStatus() == UserStatus.ACTIVE) {
				user.setStatus(UserStatus.INACTIVE);
				session.update(user);
				tx.commit();
				logger.info("Logout successful for: " + user.getUsername());
				return true;
			} else {
				logger.warn("Logout failed — user not active or not found: userId=" + userId);
			}

		} catch (Exception e) {
			if (tx != null) tx.rollback();
			logger.error("Exception during logout", e);
		} finally {
			if (session != null) session.close();
		}

		return false;
	}

	@Override
	/**
	 * Finds and returns a user by their email.
	 *
	 * @param email The email of the user.
	 * @return The User object if found, otherwise null.
	 */
	public User findByEmail(String email) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			Criteria criteria = session.createCriteria(User.class)
					.add(Restrictions.eq("email", email));
			return (User) criteria.uniqueResult();
		} catch (Exception e) {
			logger.error("Exception in findByEmail: " + email, e);
			return null;
		} finally {
			if (session != null) session.close();
		}
	}

	@Override
	/**
	 * Finds and returns a user by their username.
	 *
	 * @param username The username of the user.
	 * @return The User object if found, otherwise null.
	 */
	public User findByUsername(String username) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			Criteria criteria = session.createCriteria(User.class)
					.add(Restrictions.eq("username", username));

			User user = (User) criteria.uniqueResult();
			return user;
		} catch (Exception e) {
			logger.error("Exception during findByUsername for username: " + username, e);
			return null;
		} finally {
			if (session != null) {
				session.close();
				logger.debug("Session closed for findByUsername.");
			}
		}
	}

	@Override
	/**
	 * Handles password reset using a valid OTP, ensuring the new password doesn't match previous passwords.
	 *
	 * @param usernameOrEmail The username or email of the user.
	 * @param otpInput The OTP provided by the user.
	 * @param newPasswordHash The new password in hashed format.
	 * @return true if password reset is successful, false otherwise.
	 */
	public boolean forgotPassword(String usernameOrEmail, String otpInput, String newPasswordHash) {
		Transaction transaction = null;
		Session session = null;

		try {
			session = SessionHelper.getConnection().openSession();
			logger.debug("Session opened for forgotPassword.");

			// 1. Getting user by username or email
			Criteria userCriteria = session.createCriteria(User.class)
					.add(Restrictions.or(
							Restrictions.eq("username", usernameOrEmail),
							Restrictions.eq("email", usernameOrEmail)
							));
			User user = (User) userCriteria.uniqueResult();

			if (user == null) {
				logger.warn("User not found with username/email: " + usernameOrEmail);
				return false;
			}

			logger.info("User found: " + user.getUsername() + ", ID: " + user.getUserId());

			List<Otp> validOtps = getActiveOtpByEmail(user.getEmail(), otpInput, Reason.FORGOT_PASSWORD, new Timestamp(System.currentTimeMillis()));
			if (validOtps.isEmpty()) {
				logger.warn("Invalid or expired OTP for forgot password.");
				return false;
			}

			logger.info("Valid OTP verified for user: " + user.getUsername());


			// 3. Get last 3 passwords
			List<String> passwordHistory = getPasswordHistory(user.getUserId(), 3);

			if (passwordHistory.contains(newPasswordHash)) {
				logger.warn("New password matches one of the last 3 passwords.");
				return false;
			}

			// 4. Update password, insert into password history, expire OTP
			transaction = session.beginTransaction();

			user.setPassword(newPasswordHash);
			user.setStatus(UserStatus.INACTIVE);
			user.setUpdatedAt(new Timestamp(System.currentTimeMillis()));
			session.update(user);
			logger.info("User password and status updated for user: " + user.getUsername());


			// Save pwd to pwdhistory table
			PasswordHistory history = new PasswordHistory();
			history.setUser(user);
			history.setPasswordHash(newPasswordHash);
			session.save(history);
			logger.info("Password history record inserted for user: " + user.getUsername());

			// Expire OTP
			Otp otpToExpire = validOtps.get(0);
			otpToExpire.setStatus(OtpStatus.EXPIRED);
			otpToExpire.setExpiresAt(new Timestamp(System.currentTimeMillis()));
			session.update(otpToExpire);


			transaction.commit();
			logger.info("Password successfully reset for user: " + user.getUsername());
			return true;

		} catch (Exception e) {
			if (transaction != null) transaction.rollback();
			logger.error("Exception during forgotPassword: ", e);
			return false;
		} finally {
			if (session != null) {
				session.close();
				logger.debug("Session closed for forgotPassword.");
			}
		}
	}


	@Override
	/**
	 * Retrieves the last N password hashes for a user from password history.
	 *
	 * @param userId The user ID whose password history is needed.
	 * @param limit The number of password records to retrieve.
	 * @return List of password hashes.
	 */
	public List<String> getPasswordHistory(int userId, int limit) {
		Session session = null;

		try {
			session = SessionHelper.getConnection().openSession();
			logger.debug("Session opened for getPasswordHistory using Criteria.");

			Criteria criteria = session.createCriteria(PasswordHistory.class, "ph")
					.createAlias("ph.user", "user")  // join with User
					.add(Restrictions.eq("user.userId", userId))
					.addOrder(Order.desc("changedAt"))
					.setMaxResults(limit);

			@SuppressWarnings("unchecked")
			List<PasswordHistory> historyList = criteria.list();

			List<String> passwordHashes = new ArrayList<>();
			for (PasswordHistory ph : historyList) {
				passwordHashes.add(ph.getPasswordHash());
				logger.info("Retrieved " + passwordHashes.size() + " password(s) from history for user ID: " + userId);
			}

			logger.info("Retrieved last " + passwordHashes.size() + " password(s) using Criteria for user ID: " + userId);
			return passwordHashes;

		} catch (Exception e) {
			logger.error("Exception during getPasswordHistory (Criteria): ", e);
			return Collections.emptyList();
		} finally {
			if (session != null) {
				session.close();
				logger.debug("Session closed for getPasswordHistory (Criteria).");
			}
		}
	}

	/**
	 * Retrieves a list of active OTPs for a specific email and reason that haven't expired.
	 *
	 * @param email The email address linked to the OTP.
	 * @param otpCode The OTP code provided by the user.
	 * @param reason The reason the OTP was generated (e.g. SIGNUP, FORGOT_PASSWORD).
	 * @param now The current timestamp for validating expiration.
	 * @return List of valid OTPs.
	 */
	public List<Otp> getActiveOtpByEmail(String email, String otpCode, Reason reason, Timestamp now) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			Criteria criteria = session.createCriteria(Otp.class);
			criteria.add(Restrictions.eq("email", email));
			criteria.add(Restrictions.eq("otpCode", otpCode));
			criteria.add(Restrictions.eq("reason", reason));  
			criteria.add(Restrictions.eq("status", OtpStatus.ACTIVE));
			criteria.add(Restrictions.ge("expiresAt", now));

			@SuppressWarnings("unchecked")
			List<Otp> otpList = criteria.list();
			return otpList != null ? otpList : Collections.emptyList();
		} finally {
			if (session != null) session.close();
		}
	}

	/**
	 * Checks if a user with the given email exists.
	 *
	 * @param email The email to check.
	 * @return true if user exists with the email, false otherwise.
	 */
	public boolean existsByEmail(String email) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			Criteria criteria = session.createCriteria(User.class)
					.add(Restrictions.eq("email", email));

			return !criteria.list().isEmpty();

		} catch (Exception e) {
			logger.error("Error checking email existence", e);
			return false;
		} finally {
			if (session != null) session.close();
		}
	}

	/**
	 * Checks if a user with the given username exists.
	 *
	 * @param username The username to check.
	 * @return true if user exists with the username, false otherwise.
	 */
	public boolean existsByUsername(String username) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			Criteria criteria = session.createCriteria(User.class)
					.add(Restrictions.eq("username", username));

			return !criteria.list().isEmpty();

		} catch (Exception e) {
			logger.error("Error checking username existence", e);
			return false;
		} finally {
			if (session != null) session.close();
		}
	}

	/**
	 * Updates a user's status to ACTIVE in the system.
	 *
	 * @param userId The ID of the user whose status should be updated.
	 * @return true if the update is successful, false otherwise.
	 */
	public boolean setUserStatusActive(int userId) {
		Transaction tx = null;
		Session session = null;

		try {
			session = SessionHelper.getConnection().openSession();
			tx = session.beginTransaction();

			User user = (User) session.get(User.class, userId);
			if (user != null) {
				user.setStatus(UserStatus.ACTIVE);
				session.update(user);
				tx.commit();
				return true;
			}
		} catch (Exception e) {
			if (tx != null) tx.rollback();
			logger.error("Error updating user status to ACTIVE", e);
		} finally {
			if (session != null) session.close();
		}

		return false;
	}
}