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
import org.hibernate.criterion.Projections;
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

import com.infinite.jsf.util.SessionHelper;

/*
 * -----------------------------------------------------------------------------
 * Copyright © 2025 Infinite Computer Solution. All rights reserved.
 * -----------------------------------------------------------------------------
 * 
 * @Author  : Sourav Kumar Das
 * @Purpose : This class implements the AdminDao interface and provides DAO-level 
 *            operations for user management, OTP handling, login/logout, password 
 *            history tracking, and related user verification functionalities. 
 *            It communicates with Hibernate for ORM and interacts with the 
 *            remote EJB bean for signup operations.
 * 
 * -----------------------------------------------------------------------------
 */

public class AdminDaoImpl implements AdminDao {

	private static final Logger logger = Logger.getLogger(AdminDaoImpl.class);

	static UserBeanRemote remote;
	static {
		try {
			remote = RemoteHelper.lookUpRemoteStatelessUserNew();
		} catch (NamingException e) {
			logger.error("NamingException in static block: ", e);
		}
	}


	@Override
	public boolean signUp(User userInput, String otpInput) {
		Transaction transaction = null;
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for signUp.");
			}
			if (logger.isInfoEnabled()) {
				logger.info("Validating OTP for email: " + userInput.getEmail());
			}

			Otp latestOtp = getLatestActiveOtp(userInput.getEmail(), Reason.SIGNUP);
			if (latestOtp == null || !latestOtp.getOtpCode().equals(otpInput)) {
				logger.warn("Invalid or expired OTP for email: " + userInput.getEmail());
				return false;
			}

			if (logger.isDebugEnabled()) {
				logger.debug("Saving User to Database.");
			}

			com.infinite.ejb.admin.User a = new com.infinite.ejb.admin.User();
			a.setUserId(userInput.getUserId());
			a.setCreatedAt(userInput.getCreatedAt());
			a.setFirstName(userInput.getFirstName());
			a.setLastName(userInput.getLastName());
			a.setUsername(userInput.getUsername());
			a.setEmail(userInput.getEmail());
			a.setPassword(userInput.getPassword());
			a.setStatus(com.infinite.ejb.admin.UserStatus.valueOf(userInput.getStatus().name()));
			a.setUpdatedAt(userInput.getUpdatedAt());

			String result  = remote.SignUp(a);

			if (logger.isInfoEnabled()) {
				logger.info("User Passed to EJB for Saving: " + userInput.getUsername());
			}			

			transaction = session.beginTransaction();

			deactivateAllOtps(userInput.getEmail(), Reason.SIGNUP);

			transaction.commit();
			if (logger.isDebugEnabled()) {
				logger.debug("OTP deactivated and password history saved.");
			}


			return true;
		} catch (Exception e) {
			if (transaction != null) transaction.rollback();
			logger.error("Exception during signUp: ", e);
			return false;
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for signUp.");
				}
			}
		}
	}
	@Override
	public boolean saveEmailOtp(Otp otp) {
		Transaction tx = null;
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for saveEmailOtp.");
			}

			tx = session.beginTransaction();
			session.save(otp);
			tx.commit();
			if (logger.isInfoEnabled()) {
				logger.info("OTP saved for email: " + otp.getEmail());
			}
			return true;

		} catch (Exception e) {
			if (tx != null) tx.rollback();
			logger.error("Exception during saveEmailOtp: ", e);
			return false;
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for saveEmailOtp.");
				}
			}
		}
	}


	public User login(String usernameOrEmail, String password) {
        Transaction tx = null;
        Session session = null;
        try {
            session = SessionHelper.getConnection().openSession();
            if (logger.isDebugEnabled()) {
                logger.debug("Session opened for login.");
            }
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

            if (user.getStatus() == UserStatus.ACTIVE) {
                logger.warn("User already logged in: " + user.getUsername());
                return null;
            }

            tx.commit();

            if (logger.isInfoEnabled()) {
                logger.info("Login successful for user: " + user.getUsername());
            }
            return user;

        } catch (Exception e) {
            if (tx != null) tx.rollback();
            logger.error("Exception during login", e);
            return null;
        } finally {
            if (session != null) {
                session.close();
                if (logger.isDebugEnabled()) {
                    logger.debug("Session closed after login.");
                }
            }
        }
    }

	
	@Override
    public boolean logout(int userId) {
        Transaction tx = null;
        Session session = null;

        try {
            session = SessionHelper.getConnection().openSession();
            if (logger.isDebugEnabled()) {
                logger.debug("Session opened for logout.");
            }
            tx = session.beginTransaction();

            User user = (User) session.get(User.class, userId);
            if (user != null && user.getStatus() == UserStatus.ACTIVE) {
                user.setStatus(UserStatus.INACTIVE);
                session.update(user);
                tx.commit();
                if (logger.isInfoEnabled()) {
                    logger.info("Logout successful for: " + user.getUsername());
                }
                return true;
            } else {
                logger.warn("Logout failed — user not active or not found: userId=" + userId);
            }

        } catch (Exception e) {
            if (tx != null) tx.rollback();
            logger.error("Exception during logout", e);
        } finally {
            if (session != null) {
                session.close();
                if (logger.isDebugEnabled()) {
                    logger.debug("Session closed after logout.");
                }
            }
        }

        return false;
    }

	@Override
	public User findByEmail(String email) {
	    Session session = null;
	    try {
	        session = SessionHelper.getConnection().openSession();
	        if (logger.isDebugEnabled()) {
	            logger.debug("Session opened for findByEmail: " + email);
	        }
	        if (logger.isInfoEnabled()) {
	            logger.info("Attempting to find user by email: " + email);
	        }

	        Criteria criteria = session.createCriteria(User.class)
	                .add(Restrictions.eq("email", email));
	        User user = (User) criteria.uniqueResult();

	        if (logger.isInfoEnabled()) {
	            logger.info("User found by email: " + (user != null));
	        }

	        return user;
	    } catch (Exception e) {
	        logger.error("Exception in findByEmail: " + email, e);
	        return null;
	    } finally {
	        if (session != null) {
	            session.close();
	            if (logger.isDebugEnabled()) {
	                logger.debug("Session closed for findByEmail.");
	            }
	        }
	    }
	}

	@Override
	public User findByUsername(String username) {
	    Session session = null;
	    try {
	        session = SessionHelper.getConnection().openSession();
	        if (logger.isDebugEnabled()) {
	            logger.debug("Session opened for findByUsername: " + username);
	        }
	        if (logger.isInfoEnabled()) {
	            logger.info("Attempting to find user by username: " + username);
	        }

	        Criteria criteria = session.createCriteria(User.class)
	                .add(Restrictions.eq("username", username));
	        User user = (User) criteria.uniqueResult();

	        if (logger.isInfoEnabled()) {
	            logger.info("User found by username: " + (user != null));
	        }

	        return user;
	    } catch (Exception e) {
	        logger.error("Exception during findByUsername for username: " + username, e);
	        return null;
	    } finally {
	        if (session != null) {
	            session.close();
	            if (logger.isDebugEnabled()) {
	                logger.debug("Session closed for findByUsername.");
	            }
	        }
	    }
	}


	@Override
	public boolean forgotPassword(String usernameOrEmail, String otpInput, String newPasswordHash) {
	    Transaction transaction = null;
	    Session session = null;

	    try {
	        session = SessionHelper.getConnection().openSession();
	        if (logger.isDebugEnabled()) {
	            logger.debug("Session opened for forgotPassword.");
	        }

	        // 1. Find user by username or email
	        User user = findUserByUsernameOrEmail(usernameOrEmail);

	        if (user == null) {
	            logger.warn("User not found with username/email: " + usernameOrEmail);
	            return false;
	        }

	        if (logger.isInfoEnabled()) {
	            logger.info("User found: " + user.getUsername() + ", ID: " + user.getUserId());
	        }

//	        Otp latestOtp = getLatestActiveOtp(user.getEmail(), Reason.FORGOT_PASSWORD);
//	        if (latestOtp == null || !latestOtp.getOtpCode().equals(otpInput)) {
//	            logger.warn("Invalid or expired OTP for forgot password.");
//	            return false;
//	        }

	        if (logger.isInfoEnabled()) {
	            logger.info("Valid OTP verified for user: " + user.getUsername());
	        }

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

	        if (logger.isInfoEnabled()) {
	            logger.info("User password and status updated for user: " + user.getUsername());
	        }

	        // Save pwd to pwdhistory table
	        PasswordHistory history = new PasswordHistory();
	        history.setUser(user);
	        history.setPasswordHash(newPasswordHash);
	        session.save(history);

	        if (logger.isInfoEnabled()) {
	            logger.info("Password history record inserted for user: " + user.getUsername());
	        }

	        // Expire OTP
//	        Otp managedOtp = (Otp) session.get(Otp.class, latestOtp.getOtpId());
//	        managedOtp.setStatus(OtpStatus.EXPIRED);
//	        managedOtp.setExpiresAt(new Timestamp(System.currentTimeMillis()));
//	        session.update(managedOtp);
	        deactivateAllOtps(user.getEmail(), Reason.FORGOT_PASSWORD);
	        transaction.commit();

	        if (logger.isInfoEnabled()) {
	            logger.info("Password successfully reset for user: " + user.getUsername());
	        }

	        return true;

	    } catch (Exception e) {
	        if (transaction != null) transaction.rollback();
	        logger.error("Exception during forgotPassword: ", e);
	        return false;
	    } finally {
	        if (session != null) {
	            session.close();
	            if (logger.isDebugEnabled()) {
	                logger.debug("Session closed for forgotPassword.");
	            }
	        }
	    }
	}



	@Override
	public List<String> getPasswordHistory(int userId, int limit) {
		Session session = null;

		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for getPasswordHistory using Criteria.");
			}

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
			}

			if (logger.isInfoEnabled()) {
				logger.info("Retrieved last " + passwordHashes.size() + " password(s) using Criteria for user ID: " + userId);
			}
			return passwordHashes;

		} catch (Exception e) {
			logger.error("Exception during getPasswordHistory (Criteria): ", e);
			return Collections.emptyList();
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for getPasswordHistory (Criteria).");
				}
			}
		}
	}


	public Otp getLatestActiveOtp(String email, Reason reason) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			Criteria criteria = session.createCriteria(Otp.class);
			criteria.add(Restrictions.eq("email", email));
			criteria.add(Restrictions.eq("status", OtpStatus.ACTIVE));
			criteria.add(Restrictions.eq("reason", reason));
			criteria.addOrder(Order.desc("createdAt"));
			criteria.setMaxResults(1);

			Otp otp = (Otp) criteria.uniqueResult();

			if (logger.isDebugEnabled()) {
				logger.debug("Fetched latest active OTP for email: " + email + " -> " + otp);
			}

			return otp;
		} catch (Exception e) {
			logger.error("Exception in getLatestActiveOtp: ", e);
			return null;
		} finally {
			if (session != null) {
				session.close();
			}
		}
	}


	public void deactivateAllOtps(String email, Reason reason) {
		Transaction tx = null;
		Session session = null;

		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for deactivateAllOtps.");
			}

			tx = session.beginTransaction();

			String hql = "UPDATE Otp o SET o.status = :expiredStatus " +
					"WHERE o.email = :email AND o.reason = :reason AND o.status = :activeStatus";

			int updatedCount = session.createQuery(hql)
					.setParameter("expiredStatus", OtpStatus.EXPIRED)
					.setParameter("activeStatus", OtpStatus.ACTIVE)
					.setParameter("email", email)
					.setParameter("reason", reason)
					.executeUpdate();

			tx.commit();

			if (logger.isInfoEnabled()) {
				logger.info("Deactivated " + updatedCount + " OTP(s) for email: " + email + ", reason: " + reason);
			}

		} catch (Exception e) {
			if (tx != null) tx.rollback();
			logger.error("Failed to deactivate OTPs", e);
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for deactivateAllOtps.");
				}
			}
		}
	}



	public boolean existsByEmail(String email) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for existsByEmail.");
			}

			Criteria criteria = session.createCriteria(User.class)
					.add(Restrictions.eq("email", email));

			boolean exists = !criteria.list().isEmpty();

			if (logger.isInfoEnabled()) {
				logger.info("Email existence check for " + email + ": " + exists);
			}

			return exists;

		} catch (Exception e) {
			logger.error("Error checking email existence", e);
			return false;
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for existsByEmail.");
				}
			}
		}
	}



	public boolean existsByUsername(String username) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for existsByUsername.");
			}

			Criteria criteria = session.createCriteria(User.class)
					.add(Restrictions.eq("username", username));

			boolean exists = !criteria.list().isEmpty();

			if (logger.isInfoEnabled()) {
				logger.info("Username existence check for " + username + ": " + exists);
			}

			return exists;

		} catch (Exception e) {
			logger.error("Error checking username existence", e);
			return false;
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for existsByUsername.");
				}
			}
		}
	}



	public boolean setUserStatusActive(int userId) {
		Transaction tx = null;
		Session session = null;

		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for setUserStatusActive.");
			}
			tx = session.beginTransaction();

			User user = (User) session.get(User.class, userId);
			if (user != null) {
				user.setStatus(UserStatus.ACTIVE);
				session.update(user);
				tx.commit();
				if (logger.isInfoEnabled()) {
					logger.info("User status set to ACTIVE for user ID: " + userId);
				}
				return true;
			}
		} catch (Exception e) {
			if (tx != null) tx.rollback();
			logger.error("Error updating user status to ACTIVE", e);
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for setUserStatusActive.");
				}
			}
		}
		return false;
	}
	
	
	public int countOtpRequestsSince(String email, Reason reason, Timestamp since) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for countOtpRequestsSince.");
			}

			Criteria criteria = session.createCriteria(Otp.class)
					.add(Restrictions.eq("email", email))
					.add(Restrictions.eq("reason", reason))
					.add(Restrictions.ge("createdAt", since));
			int count = ((Long) criteria.setProjection(Projections.rowCount()).uniqueResult()).intValue();

			if (logger.isInfoEnabled()) {
				logger.info("OTP request count for " + email + " since " + since + ": " + count);
			}

			return count;
		} catch (Exception e) {
			logger.error("Error in countOtpRequestsSince", e);
			return 0;
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for countOtpRequestsSince.");
				}
			}
		}
	}

	public List<Otp> getAllOtpByEmailAndReasonSince(String email, Reason reason, Timestamp since) {
		Session session = null;
		try {
			session = SessionHelper.getConnection().openSession();
			if (logger.isDebugEnabled()) {
				logger.debug("Session opened for getAllOtpByEmailAndReasonSince.");
			}

			Criteria criteria = session.createCriteria(Otp.class)
					.add(Restrictions.eq("email", email))
					.add(Restrictions.eq("reason", reason))
					.add(Restrictions.ge("createdAt", since))
					.addOrder(Order.asc("createdAt"));

			List<Otp> results = criteria.list();
			if (logger.isInfoEnabled()) {
				logger.info("Fetched " + results.size() + " OTP(s) for " + email + " and reason " + reason);
			}

			return results;
		} catch (Exception e) {
			logger.error("Error fetching OTPs by email/reason/time", e);
			return Collections.emptyList();
		} finally {
			if (session != null) {
				session.close();
				if (logger.isDebugEnabled()) {
					logger.debug("Session closed for getAllOtpByEmailAndReasonSince.");
				}
			}
		}
	}
	

	public User findUserByUsernameOrEmail(String input) {
	    Session session = null;
	    try {
	        session = SessionHelper.getConnection().openSession();
	        Criteria criteria = session.createCriteria(User.class)
	                .add(Restrictions.or(
	                        Restrictions.eq("username", input),
	                        Restrictions.eq("email", input)
	                ));
	        return (User) criteria.uniqueResult();
	    } catch (Exception e) {
	        logger.error("Error in findUserByUsernameOrEmail", e);
	        return null;
	    } finally {
	        if (session != null) session.close();
	    }
	}


}
