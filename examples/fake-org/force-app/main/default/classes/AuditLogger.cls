public with sharing class AuditLogger {
    @InvocableMethod(label='Log audit')
    public static void run(List<String> msgs) {
        try {
            Database.LeadConvert lc = new Database.LeadConvert();
            Database.convertLead(lc);
        } catch (Exception e) {
            System.debug(e.getMessage());
        }
    }
}
