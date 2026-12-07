use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("gdpr_breaches", |table| {
            table.id();
            table.string("title");
            table.text("description").nullable();
            table.timestamp("occurred_at").nullable();
            // When the controller became aware of the breach: the 72 hours start here (Art. 33(1)).
            table.timestamp("discovered_at");
            table.timestamp("due_at").index();
            // Null while under assessment.
            table.string("risk").length(10).nullable();
            table.json("data_categories").nullable();
            table.big_integer("affected_subjects").nullable();
            table.big_integer("affected_records").nullable();
            table.text("consequences").nullable();
            table.text("measures").nullable();
            table.timestamp("authority_notified_at").nullable();
            table.string("authority_reference").nullable();
            table.text("delay_reason").nullable();
            table.boolean("further_information_owed").default(false);
            table.timestamp("further_information_at").nullable();
            table.timestamp("subjects_notified_at").nullable();
            table.text("no_subject_notice_reason").nullable();
            table.timestamp("closed_at").nullable();
            table.timestamp("created_at");
            table.timestamp("updated_at");
        })
        .await
}
