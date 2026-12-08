import common from "./common";
import account from "./account";
import adEnrollment from "./adEnrollment";
import app from "./app";
import confirm from "./confirm";
import dashboard from "./dashboard";
import firewall from "./firewall";
import help from "./help";
import login from "./login";
import monitoring from "./monitoring";
import pki from "./pki";
import publicAcme from "./publicAcme";
import system from "./system";
import targets from "./targets";
import tenants from "./tenants";
import users from "./users";
import vault from "./vault";
import wizard from "./wizard";

/** Referenzsprache: Struktur und Schlüssel aller anderen Sprachen leiten sich hiervon ab. */
export const de = { common, account, adEnrollment, app, confirm, dashboard, firewall, help, login, monitoring, pki, publicAcme, system, targets, tenants, users, vault, wizard } as const;
