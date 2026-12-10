STATUS: DRAFT-2 (2026-10-09): the lists as this capture code records them
(R: lm, glm, nls, lmer, glmer, feols, felm, ivreg, plm, coxph; Python: every
statsmodels RegressionModel.fit, the discrete models' fit, GLM.fit,
sklearn LinearRegression.fit with null standard errors); marginaleffects,
emmeans, linearmodels.PanelOLS and get_margeff stay listed, to be captured
when the libraries are in hand; linearHypothesis, t_test and predict were
removed, since a test table or a prediction is not a coefficient record in
version 1. Freeze at designation; rho records the count of Q records, so
two implementations must hold identical lists.
Re-synced 2026-09-01: the lists cover the standard post-estimation
families (marginal effects, predictions, linear and nonlinear
combinations, tests), since those are the numbers tables print; a
quantity outside them reaches Q only through the author-callable emit
command (capture/README.md).  Records from estimators without standard
errors (e.g. sklearn LinearRegression) carry null standard_errors.
