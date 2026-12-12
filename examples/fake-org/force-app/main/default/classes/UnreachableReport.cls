public without sharing class UnreachableReport {
    public static List<Contact> all() { return [SELECT Id, Email FROM Contact]; }
}
